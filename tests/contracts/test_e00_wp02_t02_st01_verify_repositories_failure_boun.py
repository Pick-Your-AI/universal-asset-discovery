"""Offline negative and boundary replay tests for UAD-E00-WP02-T02-ST01 (#194).

Replays every negative and boundary case (and verifies full 8-case coverage) in
``tests/fixtures/planning/e00/repositories.json`` against the parent contract
module ``docs/planning/e00/test_e00_repositories.py`` and specification
``docs/planning/e00/repositories.md``.

Asserts:
- Separate expected vs observed outcomes across all 8 fixture cases (4 mapped
  in ``acceptance_evidence`` and 4 with per-case ``observed`` entries).
- Second dry-run after owner-approved apply produces zero operations.
- Name collision, public visibility, and branch/ruleset settings mismatches block
  with zero writes, and name collision precedes public visibility/settings drift.
- Unapproved apply refuses with ``OwnerApprovalRequiredError`` and zero writes.
- Synthetic-only boundary (``synthetic_only=True``, ``live_pass=False``,
  ``live_operations=False``) and zero secrets or telemetry markers.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "repositories.json"
PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_repositories.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "repositories.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E00-WP02-T02-ST01.md"

MODULE_KEY = "uad_e00_wp02_t02_st01_repositories"

EXPECTED_CASE_IDS = frozenset(
    {
        "missing_repo_creates",
        "matching_repo_reuses",
        "name_collision_blocks",
        "public_visibility_blocks",
        "settings_mismatch_blocks",
        "ruleset_mismatch_blocks",
        "name_collision_precedes_public_visibility",
        "unrelated_repo_present_still_creates",
    }
)

UNMAPPED_WITH_PER_CASE_OBSERVED = frozenset(
    {
        "matching_repo_reuses",
        "settings_mismatch_blocks",
        "name_collision_precedes_public_visibility",
        "unrelated_repo_present_still_creates",
    }
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = frozenset(
    {
        "matching_repo_reuses",
        "name_collision_blocks",
        "public_visibility_blocks",
        "settings_mismatch_blocks",
        "ruleset_mismatch_blocks",
        "name_collision_precedes_public_visibility",
        "unrelated_repo_present_still_creates",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
)

FORBIDDEN_LITERAL_MARKERS = (
    "token:",
    "password",
    "client_secret",
    "serial_number",
    "mac_address",
    "device_uuid",
)


def _load_parent_contract() -> Any:
    """Load parent T01 contract module under a unique ST01 sys.modules key before exec_module."""
    assert MODULE_KEY.startswith("uad_e00_wp02_t02_st01_")
    if MODULE_KEY in sys.modules:
        return sys.modules[MODULE_KEY]
    spec = importlib.util.spec_from_file_location(MODULE_KEY, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[MODULE_KEY] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def test_parent_module_loads_with_unique_st01_sys_modules_key() -> None:
    """Parent contract module loads cleanly via unique sys.modules registration pre-exec."""
    parent = _load_parent_contract()
    assert MODULE_KEY in sys.modules
    assert sys.modules[MODULE_KEY] is parent
    assert hasattr(parent, "DesiredRepo")
    assert hasattr(parent, "SyntheticRepoApi")
    assert hasattr(parent, "dry_run")
    assert hasattr(parent, "apply")
    assert hasattr(parent, "OwnerApprovalRequiredError")


def test_fixture_synthetic_boundaries_and_unsupported_conditions() -> None:
    """Fixture enforces synthetic_only=True, live_operations=False, and explicit blocked conditions."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern
    for marker in FORBIDDEN_LITERAL_MARKERS:
        assert marker not in raw, marker

    fixture = json.loads(raw)
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    preconditions = fixture["preconditions"]
    assert preconditions["offline_replay_only"] is True
    assert preconditions["live_operations"] is False
    assert preconditions["credentials_committed"] is False
    assert preconditions["device_or_user_telemetry"] is False
    assert preconditions["apply_requires_owner_approval"] is True

    required_unsupported = {
        "live_github_api_mutations",
        "unapproved_apply_without_owner_gate",
        "name_collision_under_different_owner",
        "public_or_non_private_visibility",
        "default_branch_or_ruleset_drift",
    }
    assert required_unsupported <= set(preconditions["unsupported_or_blocked_conditions"])


def test_all_eight_cases_have_separate_observed_evidence() -> None:
    """Every case in cases[] has either per-case observed or acceptance_evidence observed."""
    fixture = _load_fixture()
    cases_by_id = _cases_by_id(fixture)
    assert set(cases_by_id) == EXPECTED_CASE_IDS

    evidence = fixture["acceptance_evidence"]
    evidence_case_ids = {evidence["second_dry_run_idempotency"]["input"]["case_id"]}
    evidence_case_ids.update(entry["case_id"] for entry in evidence["failure_and_refusal_states"])

    per_case_observed_ids = {
        case_id for case_id, case in cases_by_id.items() if "observed" in case
    }
    assert UNMAPPED_WITH_PER_CASE_OBSERVED <= per_case_observed_ids
    assert (evidence_case_ids | per_case_observed_ids) == EXPECTED_CASE_IDS

    for case_id in UNMAPPED_WITH_PER_CASE_OBSERVED:
        observed = cases_by_id[case_id]["observed"]
        assert observed["live_pass"] is False, case_id
        assert observed["synthetic_only"] is True, case_id


@pytest.mark.parametrize("case_id", sorted(NEGATIVE_AND_BOUNDARY_CASE_IDS))
def test_negative_and_boundary_cases_replay_against_parent_contract(case_id: str) -> None:
    """Replay each negative/boundary case through dry_run and apply and check expected vs observed."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    desired = parent.DesiredRepo(**fixture["desired"])
    case = _cases_by_id(fixture)[case_id]

    api = parent.SyntheticRepoApi(case["repos"])
    plan = parent.dry_run(desired, api)

    assert plan.decision == case["expected_decision"], case_id
    if "expected_operations" in case:
        assert list(plan.operations) == case["expected_operations"], case_id
    if "expected_reason" in case:
        assert plan.reason == case["expected_reason"], case_id
    assert not any(entry.startswith("create_repo:") for entry in api.op_log), case_id

    if "observed" in case:
        observed = case["observed"]
        assert observed["live_pass"] is False
        assert observed["synthetic_only"] is True
        assert plan.decision == observed["decision"] == case["expected_decision"]
        assert list(plan.operations) == observed["operations"]
        assert plan.reason == observed["reason"]
        assert api.op_log == observed["op_log"]


def test_blocking_cases_refuse_apply_with_zero_writes() -> None:
    """Name collision, public visibility, branch drift, ruleset drift, and precedence all block."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    desired = parent.DesiredRepo(**fixture["desired"])
    cases_by_id = _cases_by_id(fixture)

    blocking_expectations = {
        "name_collision_blocks": "name_collision",
        "public_visibility_blocks": "public_visibility",
        "settings_mismatch_blocks": "settings_mismatch",
        "ruleset_mismatch_blocks": "settings_mismatch",
        "name_collision_precedes_public_visibility": "name_collision",
    }

    for case_id, expected_reason in blocking_expectations.items():
        case = cases_by_id[case_id]
        api = parent.SyntheticRepoApi(case["repos"])
        plan = parent.dry_run(desired, api)

        assert plan.decision == "block", case_id
        assert plan.reason == expected_reason == case["expected_reason"], case_id
        assert plan.operations == (), case_id

        with pytest.raises(parent.OwnerApprovalRequiredError):
            parent.apply(plan, desired, api, approved=True)

        create_writes = sum(1 for entry in api.op_log if entry.startswith("create_repo:"))
        assert create_writes == 0, case_id

        if "observed" in case:
            obs = case["observed"]
            assert obs["decision"] == "block"
            assert obs["reason"] == expected_reason
            assert obs["apply_refused"] is True
            assert obs["error"] == "OwnerApprovalRequiredError"
            assert obs["create_writes"] == 0
            assert obs["live_pass"] is False
            assert obs["synthetic_only"] is True


def test_name_collision_precedence_over_public_visibility_and_settings_drift() -> None:
    """Boundary: different-owner repo that is also public with branch+ruleset drift blocks as name_collision."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    desired = parent.DesiredRepo(**fixture["desired"])
    case = _cases_by_id(fixture)["name_collision_precedes_public_visibility"]

    assert case["kind"] == "boundary"
    repo = case["repos"][0]
    assert repo["owner"] != desired.owner
    assert repo["visibility"] == "public"
    assert repo["default_branch"] != desired.default_branch
    assert repo["ruleset"] != desired.ruleset

    api = parent.SyntheticRepoApi(case["repos"])
    plan = parent.dry_run(desired, api)
    assert plan.decision == case["expected_decision"] == case["observed"]["decision"] == "block"
    assert plan.reason == case["expected_reason"] == case["observed"]["reason"] == "name_collision"
    assert list(plan.operations) == case["expected_operations"] == case["observed"]["operations"] == []


def test_matching_repo_reuses_and_second_dry_run_is_zero_operations() -> None:
    """Matching private repo reuses idempotently with zero operations across dry-run and apply."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    desired = parent.DesiredRepo(**fixture["desired"])
    case = _cases_by_id(fixture)["matching_repo_reuses"]
    obs = case["observed"]

    api = parent.SyntheticRepoApi(case["repos"])
    first = parent.dry_run(desired, api)
    assert first.decision == case["expected_decision"] == obs["decision"] == "reuse"
    assert list(first.operations) == case["expected_operations"] == obs["operations"] == []
    assert api.op_log == obs["op_log"]

    parent.apply(first, desired, api, approved=True)
    second = parent.dry_run(desired, api)
    assert second.decision == obs["second_dry_run_decision"] == "reuse"
    assert list(second.operations) == obs["second_dry_run_operations"] == []
    assert sum(1 for entry in api.op_log if entry.startswith("create_repo:")) == obs["create_writes"] == 0


def test_unrelated_repo_present_boundary_still_creates_and_gates_apply() -> None:
    """Boundary: unrelated private repo under same owner does not block or falsely satisfy target."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    desired = parent.DesiredRepo(**fixture["desired"])
    case = _cases_by_id(fixture)["unrelated_repo_present_still_creates"]
    obs = case["observed"]

    assert case["kind"] == "boundary"
    assert case["repos"][0]["owner"] == desired.owner
    assert case["repos"][0]["name"] != desired.name

    api = parent.SyntheticRepoApi(case["repos"])
    plan = parent.dry_run(desired, api)
    assert plan.decision == case["expected_decision"] == obs["decision"] == "create"
    assert list(plan.operations) == case["expected_operations"] == obs["operations"]
    assert sum(1 for entry in api.op_log if entry.startswith("create_repo:")) == obs["create_writes_during_dry_run"] == 0

    with pytest.raises(parent.OwnerApprovalRequiredError) as exc_info:
        parent.apply(plan, desired, api, approved=False)
    assert type(exc_info.value).__name__ == obs["error"]
    assert obs["unapproved_apply_refused"] is True
    assert sum(1 for entry in api.op_log if entry.startswith("create_repo:")) == 0

    parent.apply(plan, desired, api, approved=True)
    second = parent.dry_run(desired, api)
    assert second.decision == obs["second_dry_run_decision_after_approved_apply"] == "reuse"
    assert list(second.operations) == obs["second_dry_run_operations_after_approved_apply"] == []


def test_acceptance_evidence_expected_vs_observed_parity() -> None:
    """All acceptance_evidence entries match live replay and separate expected vs observed parity."""
    parent = _load_parent_contract()
    fixture = _load_fixture()
    desired = parent.DesiredRepo(**fixture["desired"])
    cases_by_id = _cases_by_id(fixture)
    evidence = fixture["acceptance_evidence"]

    idem = evidence["second_dry_run_idempotency"]
    idem_case = cases_by_id[idem["input"]["case_id"]]
    idem_api = parent.SyntheticRepoApi(idem_case["repos"])
    first_plan = parent.dry_run(desired, idem_api)
    assert first_plan.decision == idem["expected"]["first_decision"] == idem["observed"]["first_decision"]
    assert list(first_plan.operations) == idem["expected"]["first_operations"] == idem["observed"]["first_operations"]
    assert sum(1 for e in idem_api.op_log if e.startswith("create_repo:")) == idem["expected"]["create_calls_during_dry_runs"] == 0

    parent.apply(first_plan, desired, idem_api, approved=idem["input"]["apply_approved"])
    assert sum(1 for e in idem_api.op_log if e.startswith("create_repo:")) == idem["observed"]["apply_create_calls"] == 1

    log_idx = len(idem_api.op_log)
    second_plan = parent.dry_run(desired, idem_api)
    assert second_plan.decision == idem["expected"]["second_decision"] == idem["observed"]["second_decision"] == "reuse"
    assert list(second_plan.operations) == idem["expected"]["second_operations"] == idem["observed"]["second_operations"] == []
    assert sum(1 for e in idem_api.op_log[log_idx:] if e.startswith("create_repo:")) == 0

    for entry in evidence["failure_and_refusal_states"]:
        case = cases_by_id[entry["case_id"]]
        api = parent.SyntheticRepoApi(case["repos"])
        plan = parent.dry_run(desired, api)
        exp = entry["expected"]
        obs = entry["observed"]
        assert plan.decision == exp["dry_run_decision"] == obs["dry_run_decision"]
        if "reason" in exp:
            assert plan.reason == exp["reason"] == obs["reason"]
        with pytest.raises(parent.OwnerApprovalRequiredError) as exc_info:
            parent.apply(plan, desired, api, approved=entry["apply_approved"])
        assert type(exc_info.value).__name__ == exp["error"] == obs["error"]
        assert sum(1 for e in api.op_log if e.startswith("create_repo:")) == exp["create_writes"] == obs["create_writes"] == 0


def test_st01_work_item_and_contract_doc_alignment() -> None:
    """ST01 work item, contract doc, and fixture stay aligned on negative/boundary rules."""
    work_item = WORK_ITEM_PATH.read_text(encoding="utf-8")
    doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E00-WP02-T02-ST01" in work_item
    assert "tests/fixtures/planning/e00/repositories.json" in work_item
    assert "Second dry-run produces zero operations; name collision and public visibility block." in work_item
    for phrase in ("idempotent", "owner-approved", "name collision", "Public visibility"):
        assert phrase in doc, phrase
