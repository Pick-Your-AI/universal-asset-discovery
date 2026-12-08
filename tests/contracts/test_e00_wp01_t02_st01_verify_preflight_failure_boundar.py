"""Offline stdlib-only contract replay tests for UAD-E00-WP01-T02-ST01 (#193).

Replays every negative and boundary case in
``tests/fixtures/planning/e00/preflight.json`` against the real preflight
contract module (``docs/planning/e00/test_e00_preflight.py``) and cross-checks
against ``docs/planning/e00/preflight.md`` and parent contract rules.

Verifies:
- Separate ``input``, ``expected``, and ``observed`` blocks with parity against
  replayed execution.
- Explicit synthetic bounds (``synthetic_only=True``, ``live_pass=False`` via
  ``live_network=False`` and ``synthetic_offline_replay_only_not_live_pass``).
- Permission denied (403) and existing private repo (200 private, including
  viewer-404 / owner-200) fixtures stay ``blocked``, identify unsupported or
  denied permissions, and never trigger creation.
- 404 (name available) and 403 (permission denied) are never conflated.
- Boundary cases remain ``pending_resolution`` with explicit ``unresolved``
  cells and ``signed_off is False``.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import importlib.util
import json
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "preflight.json"
PREFLIGHT_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "preflight.md"
PREFLIGHT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_preflight.py"
PARENT_CONTRACT_PATH = ROOT / "tests" / "contracts" / "test_e00_wp01_t02_preflight.py"

PREFLIGHT_MOD_KEY = "uad_e00_wp01_t02_st01_preflight"
PARENT_CONTRACT_MOD_KEY = "uad_e00_wp01_t02_st01_parent_contract"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a repo module cleanly, registering sys.modules before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PREFLIGHT_MOD = _load_module(PREFLIGHT_MOD_KEY, PREFLIGHT_MODULE_PATH)
PARENT_CONTRACT_MOD = _load_module(PARENT_CONTRACT_MOD_KEY, PARENT_CONTRACT_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in CASES if case["kind"] in ("negative", "boundary")
]
NEGATIVE_CASES: list[dict[str, Any]] = [
    case for case in CASES if case["kind"] == "negative"
]
BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in CASES if case["kind"] == "boundary"
]


def _build_synthetic_api(case: dict[str, Any]) -> Any:
    """Build an in-memory SyntheticGitHub instance from a fixture case input."""
    responses: dict[tuple[str, str, str], tuple[int, dict[str, Any]]] = {}
    for entry in case["input"]["responses"]:
        key = (entry["session"], entry["resource"], entry["key"])
        responses[key] = (int(entry["status"]), dict(entry["body"]))
    return PREFLIGHT_MOD.SyntheticGitHub(responses=responses)


def _replay_offline(case: dict[str, Any]) -> Any:
    """Replay a fixture case through run_preflight with network/subprocess blocked."""
    inp = case["input"]
    api = _build_synthetic_api(case)
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        ),
    ):
        return PREFLIGHT_MOD.run_preflight(
            inp["org"],
            inp["repo_name"],
            inp["visibility_target"],
            api,
        )


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Modules register under unique uad_e00_wp01_t02_st01_* keys without __init__.py."""
    assert PREFLIGHT_MOD_KEY in sys.modules
    assert PARENT_CONTRACT_MOD_KEY in sys.modules
    assert sys.modules[PREFLIGHT_MOD_KEY] is PREFLIGHT_MOD
    assert sys.modules[PARENT_CONTRACT_MOD_KEY] is PARENT_CONTRACT_MOD
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()


def test_fixture_synthetic_only_non_live_and_separate_outcome_blocks() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and separate outcome schemas."""
    assert FIXTURE["fixture_id"] == "planning.e00.preflight.v1"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["collection_scope"] == "control_plane_only"
    assert FIXTURE["data_plane_untouched"] is True
    assert set(FIXTURE["read_only_operations"]) == PREFLIGHT_MOD.READ_OPS
    assert "create_repo" in FIXTURE["forbidden_operations"]

    assert len(NEGATIVE_CASES) == 5
    assert len(BOUNDARY_CASES) == 6
    assert len(NEGATIVE_AND_BOUNDARY_CASES) == 11
    assert len(CASES) == len(CASES_BY_ID) == 12

    for case in NEGATIVE_AND_BOUNDARY_CASES:
        case_id = case["case_id"]
        preconditions = case["input"]["preconditions"]
        expected = case["expected"]
        observed = case["observed"]

        assert preconditions["live_network"] is False, case_id
        assert preconditions["sessions"] == ["viewer", "owner"], case_id
        assert expected is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert "trigger_creation" in expected and "reason" in expected, case_id
        assert "unsupported_or_denied_permissions" in expected, case_id
        assert "creation_triggered" in observed and "status_note" in observed, case_id
        assert "op_log" in observed, case_id

        # Explicit non-live pass semantics: live_pass=False, synthetic_only=True.
        live_pass = preconditions["live_network"] is True and observed["status_note"] == "live_pass"
        assert live_pass is False, case_id
        assert observed["status_note"] == "synthetic_offline_replay_only_not_live_pass", case_id
        assert expected["trigger_creation"] is False, case_id
        assert observed["creation_triggered"] is False, case_id


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_CASES],
)
def test_replay_negative_and_boundary_case_matches_expected_and_observed(
    case: dict[str, Any],
) -> None:
    """Every negative/boundary case replays deterministically and matches expected and observed."""
    case_id = case["case_id"]
    expected = case["expected"]
    observed = case["observed"]

    run = _replay_offline(case)

    # Separate parity check against expected outcome block.
    assert run.checklist.decision == expected["decision"], case_id
    assert run.checklist.decision != "create_allowed", case_id
    assert run.checklist.signed_off is expected["signed_off"] is False, case_id
    assert run.checklist.cells == expected["cells"], case_id
    assert run.checklist.unresolved() == expected["unresolved"], case_id
    assert set(run.checklist.cells.keys()) == set(PREFLIGHT_MOD.REQUIRED_CELLS), case_id

    # Separate parity check against recorded observed outcome block.
    assert run.checklist.decision == observed["decision"], case_id
    assert run.checklist.signed_off is observed["signed_off"] is False, case_id
    assert run.checklist.cells == observed["cells"], case_id
    assert run.checklist.unresolved() == observed["unresolved"], case_id
    assert run.op_log == observed["op_log"], case_id

    # Read-only invariant: zero creation/mutation verbs anywhere in op_log.
    for entry in run.op_log:
        op = entry.split(":", 1)[0]
        assert op in PREFLIGHT_MOD.READ_OPS, (case_id, entry)
        assert not any(
            verb in entry for verb in ("create", "update", "delete", "patch", "post", "put")
        ), (case_id, entry)


def test_permission_denied_403_cases_block_and_distinguish_from_404() -> None:
    """403 permission denials block preflight, report denied perms, and never conflate with 404."""
    pf02 = CASES_BY_ID["pf-02-permission-denied-org-and-repo-403"]
    run02 = _replay_offline(pf02)
    assert run02.checklist.decision == "blocked"
    assert run02.checklist.signed_off is False
    assert run02.checklist.cells["org_exists"] == "permission_denied"
    assert run02.checklist.cells["name_availability"] == "permission_denied"
    assert run02.checklist.unresolved() == ["project_owner_sanction", "visibility_observed"]
    assert pf02["expected"]["reason"] == "permission_denied_distinct_from_404"
    assert pf02["expected"]["unsupported_or_denied_permissions"] == [
        "viewer:get_org:403",
        "owner:get_repo:403",
    ]

    pf03 = CASES_BY_ID["pf-03-permission-denied-collaborators-and-protection-403"]
    run03 = _replay_offline(pf03)
    assert run03.checklist.decision == "blocked"
    assert run03.checklist.signed_off is False
    assert run03.checklist.cells["name_availability"] == "available"
    assert run03.checklist.cells["collaborator_roles"] == "permission_denied"
    assert run03.checklist.cells["signing_required"] == "permission_denied"
    assert pf03["expected"]["unsupported_or_denied_permissions"] == [
        "owner:list_collaborators:403",
        "owner:get_branch_protection:403",
    ]

    # Compare against positive 404 case to prove 404 != 403.
    pf01 = CASES_BY_ID["pf-01-healthy-private-create-allowed"]
    run01 = _replay_offline(pf01)
    assert run01.checklist.cells["name_availability"] == "available"
    assert run02.checklist.cells["name_availability"] == "permission_denied"
    assert run01.checklist.cells["name_availability"] != run02.checklist.cells["name_availability"]


def test_existing_private_and_visibility_mismatch_cases_block_creation() -> None:
    """Existing private repos (including viewer-404/owner-200) and mismatches never create."""
    pf04 = CASES_BY_ID["pf-04-existing-private-repo-blocked"]
    run04 = _replay_offline(pf04)
    assert run04.checklist.decision == "blocked"
    assert run04.checklist.signed_off is False
    assert run04.checklist.cells["name_availability"] == "repo_exists"
    assert run04.checklist.cells["visibility_observed"] == "private"
    assert pf04["expected"]["reason"] == "repo_exists"

    pf05 = CASES_BY_ID["pf-05-existing-private-repo-viewer-404-owner-200"]
    run05 = _replay_offline(pf05)
    assert run05.checklist.decision == "blocked"
    assert run05.checklist.signed_off is False
    assert run05.checklist.cells["name_availability"] == "repo_exists"
    assert run05.checklist.cells["visibility_observed"] == "private"
    assert pf05["expected"]["unsupported_or_denied_permissions"] == [
        "viewer:private_repo_unobservable:404"
    ]

    pf06 = CASES_BY_ID["pf-06-existing-public-repo-visibility-mismatch-blocked"]
    run06 = _replay_offline(pf06)
    assert run06.checklist.decision == "blocked"
    assert run06.checklist.signed_off is False
    assert run06.checklist.cells["name_availability"] == "repo_exists"
    assert run06.checklist.cells["visibility_observed"] == "public"
    assert pf06["expected"]["reason"] == "repo_exists_and_visibility_mismatch"


def test_boundary_cases_preserve_explicit_unresolved_cells_and_block_sign_off() -> None:
    """Every boundary case yields pending_resolution, explicit unresolved cells, signed_off=False."""
    expected_unresolved_by_case = {
        "pf-07-branch-protection-404-unresolved": ["signing_required"],
        "pf-08-org-2fa-disabled-unresolved": ["org_policy_2fa"],
        "pf-09-incomplete-collaborator-roles-unresolved": ["collaborator_roles"],
        "pf-10-transport-failure-owner-repo-unresolved": [
            "name_availability",
            "visibility_observed",
        ],
        "pf-11-org-not-found-404-pending-resolution": [
            "org_exists",
            "org_policy_2fa",
            "project_owner_sanction",
        ],
        "pf-12-empty-visibility-target-unresolved": ["visibility_target"],
    }
    assert set(expected_unresolved_by_case) == {case["case_id"] for case in BOUNDARY_CASES}

    for case_id, expected_unresolved in expected_unresolved_by_case.items():
        case = CASES_BY_ID[case_id]
        run = _replay_offline(case)
        assert run.checklist.decision == "pending_resolution", case_id
        assert run.checklist.signed_off is False, case_id
        assert case["expected"]["reason"] == "unresolved_cells_remain", case_id
        assert run.checklist.unresolved() == expected_unresolved, case_id
        for cell_name in expected_unresolved:
            assert run.checklist.cells[cell_name] == "unresolved", (case_id, cell_name)


def test_contract_hard_guards_reject_write_ops_and_owner_org_403() -> None:
    """Direct synthetic guards verify write-op rejection and owner org 403 blocking."""
    healthy_case = CASES_BY_ID["pf-01-healthy-private-create-allowed"]
    api = _build_synthetic_api(healthy_case)

    with pytest.raises(AssertionError, match="write op leaked: create_repo"):
        api._call("owner", "create_repo", "Pick-Your-AI/universal-asset-discovery")

    # Owner get_org returning 403 must mark org_policy_2fa permission_denied and block.
    api.responses[("owner", "org", "Pick-Your-AI")] = (403, {})
    run = PREFLIGHT_MOD.run_preflight(
        "Pick-Your-AI",
        "universal-asset-discovery",
        "private",
        api,
    )
    assert run.checklist.cells["org_policy_2fa"] == "permission_denied"
    assert run.checklist.decision == "blocked"
    assert run.checklist.signed_off is False


def test_preflight_doc_matches_st01_failure_and_boundary_invariants() -> None:
    """preflight.md documents all ST01 negative/boundary semantics and read-only rules."""
    doc = PREFLIGHT_DOC_PATH.read_text(encoding="utf-8")
    for marker in (
        "Permission denied and existing-private-repo fixtures never trigger creation",
        "never conflated",
        "permission_denied",
        "repo_exists",
        "pending_resolution",
        "blocked",
    ):
        assert marker in doc, marker
