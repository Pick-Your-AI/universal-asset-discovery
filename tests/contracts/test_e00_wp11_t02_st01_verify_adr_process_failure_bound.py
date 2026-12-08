"""Offline stdlib-only negative & boundary contract replay for UAD-E00-WP11-T02-ST01 (#203).

Replays every negative and boundary case in
``tests/fixtures/planning/e00/adr-process.json`` against the real ADR process
contract module (``docs/planning/e00/test_e00_adr_process.py``), the parent T02
contract (``tests/contracts/test_e00_wp11_t02_adr_process.py``), and
``docs/planning/e00/adr-process.md``.

Verifies:
- Separate recording of ``input`` / ``preconditions``, ``expected`` outcome,
  ``failure_state``, and ``observed`` outcome (plus ``observed_outcomes`` ledger).
- Explicit synthetic bounds (``synthetic_only=True``, ``live_pass=False`` via
  ``live_operations_allowed=False`` and ``live_pass_claimed=False``) and
  identification of unsupported platforms and missing permissions.
- Lint rejection of missing alternatives (empty list and omitted key), broken
  supersedes chains, 2-node and self supersedes cycles, invalid statuses, and
  deterministic multi-defect reporting.
- Refusal of disallowed or under-evidenced status transitions and combined
  licensing + privileges ADRs.
- Pure, read-only offline execution with unique ``sys.modules`` registration
  (``uad_e00_wp11_t02_st01_*``) before ``exec_module``.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "adr-process.json"
ADR_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_adr_process.py"
ADR_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "adr-process.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PARENT_CONTRACT_PATH = ROOT / "tests" / "contracts" / "test_e00_wp11_t02_adr_process.py"

ADR_MOD_KEY = "uad_e00_wp11_t02_st01_adr_process"
PARENT_CONTRACT_MOD_KEY = "uad_e00_wp11_t02_st01_parent_contract"

NEGATIVE_CASE_IDS = (
    "ADR-05-NEG-MISSING-ALTERNATIVES-EMPTY-LIST",
    "ADR-06-NEG-MISSING-ALTERNATIVES-KEY-OMITTED",
    "ADR-07-NEG-BROKEN-SUPERSEDES-CHAIN",
    "ADR-08-NEG-SUPERSEDES-CYCLE",
    "ADR-09-NEG-INVALID-STATUS",
    "ADR-10-NEG-COMBINED-LINT-FAILURES",
    "ADR-11-NEG-DISALLOWED-STATUS-TRANSITIONS",
    "ADR-12-NEG-COMBINED-LICENSING-AND-PRIVILEGES-REFUSED",
)

BOUNDARY_CASE_IDS = (
    "ADR-13-BND-PROPOSED-NULL-DECISION-DATE-VALID",
    "ADR-14-BND-SELF-SUPERSEDES-CYCLE",
    "ADR-15-BND-UNSUPPORTED-PLATFORM-AND-MISSING-PERMISSIONS-NOT-LIVE-PASS",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "xoxb-",
    "AKIA",
    "AIza",
    "sk_live_",
    "password",
    "client_secret",
    "token:",
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo module with a unique uad_e00_wp11_t02_st01_* sys.modules key."""
    assert module_key.startswith("uad_e00_wp11_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ADR_MOD = _load_module(ADR_MOD_KEY, ADR_MODULE_PATH)
PARENT_CONTRACT_MOD = _load_module(PARENT_CONTRACT_MOD_KEY, PARENT_CONTRACT_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _negative_and_boundary_cases(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    return [case for case in fixture["cases"] if case["kind"] in {"negative", "boundary"}]


def _resolve_input_adrs(fixture: dict[str, Any], case: dict[str, Any]) -> list[dict[str, Any]]:
    case_input = case["input"]
    if case_input.get("adrs_source") == "top_level_adrs":
        return copy.deepcopy(fixture["adrs"])
    return copy.deepcopy(case_input["adrs"])


def _replay_case_offline(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay a single fixture case offline with network and subprocess blocked."""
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
        case_input = copy.deepcopy(case["input"])
        if "transitions" in case_input:
            transition_results = [
                PARENT_CONTRACT_MOD._evaluate_status_transition(item)
                for item in case_input["transitions"]
            ]
            rejected = any(res != "accepted" for res in transition_results)
            return {
                "mode": "transitions",
                "transition_results": transition_results,
                "lint_errors": None,
                "separation_error": None,
                "disposition": "refused" if rejected else "accepted",
                "rejected": rejected,
            }

        adrs = _resolve_input_adrs(fixture, case)
        lint_errors = ADR_MOD.lint(adrs)
        separation_error = PARENT_CONTRACT_MOD._check_decision_separation(adrs)
        rejected = bool(lint_errors or separation_error)
        return {
            "mode": "adrs",
            "transition_results": None,
            "lint_errors": lint_errors,
            "separation_error": separation_error,
            "disposition": "refused" if rejected else "accepted",
            "rejected": rejected,
        }


def _build_replay_envelope(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Return a structured envelope separating input, expected, failure_state, and observed."""
    replayed = _replay_case_offline(fixture, case)
    preconditions = copy.deepcopy(case["preconditions"])
    live_pass = bool(
        fixture["contains_live_operations"]
        or preconditions["live_operations_allowed"]
        or case["observed"]["live_pass_claimed"]
    )
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": live_pass,
        "input": {
            "preconditions": preconditions,
            "payload": copy.deepcopy(case["input"]),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "ledger_entry": copy.deepcopy(fixture["observed_outcomes"][case["case_id"]]),
            "replayed": replayed,
        },
    }


def test_unique_sys_modules_registration_and_no_init_files() -> None:
    """Target modules register under uad_e00_wp11_t02_st01_* keys without __init__.py."""
    assert ADR_MOD_KEY in sys.modules
    assert PARENT_CONTRACT_MOD_KEY in sys.modules
    assert sys.modules[ADR_MOD_KEY] is ADR_MOD
    assert sys.modules[PARENT_CONTRACT_MOD_KEY] is PARENT_CONTRACT_MOD
    for attr in ("VALID_STATUSES", "lint", "_load_fixture", "test_valid_adrs_pass_lint"):
        assert hasattr(ADR_MOD, attr), attr
    assert ADR_MOD.VALID_STATUSES == {"proposed", "accepted", "superseded", "rejected"}

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e00",
        ROOT / "docs" / "planning" / "e00",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_synthetic_bounds_live_pass_false_and_doc_alignment() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and aligns with adr-process.md."""
    fixture = _load_fixture()
    synthetic_only = fixture["synthetic_only"]
    live_pass = fixture["contains_live_operations"]

    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "adr-process.v1"
    assert fixture["work_item"] == "UAD-E00-WP11-T02"
    assert fixture["issue"] == 171
    assert fixture["subtask"] == {"id": "UAD-E00-WP11-T02-ST01", "issue": 203}
    assert synthetic_only is True
    assert live_pass is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["passive_discovery_only"] is True
    assert fixture["compute_opt_in_default"] is False
    assert fixture["collection_isolation"] == {
        "unit_records_schema": "user_data",
        "catalog_schemas": ["hardware_catalog", "software_catalog"],
        "governance_only": True,
    }

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["validator_mode"] == "read_only"
    assert set(pre["supported_statuses"]) == ADR_MOD.VALID_STATUSES
    assert pre["unsupported_platforms"] == ["windows_unverified_offline_runner"]
    assert pre["required_permissions"] == ["read:repo_docs"]
    assert {"live_github_write", "live_branch_mutation", "live_merge", "data_plane_mutation"} <= set(
        pre["unsupported_operations"]
    )

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw_fixture, marker
    assert not re.search(r"\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b", raw_fixture, re.IGNORECASE)

    doc = ADR_DOC_PATH.read_text(encoding="utf-8")
    for rule in ("missing_alternatives", "broken_supersedes_chain", "supersedes_cycle"):
        assert rule in doc, rule
    assert "separate" in doc.lower()
    assert "licensing" in doc.lower()
    assert "privilege" in doc.lower()
    assert THREE_COLLECTIONS_DOC_PATH.is_file()


def test_negative_and_boundary_case_inventory_and_separate_blocks() -> None:
    """All 11 negative & boundary cases exist with distinct input/expected/failure/observed blocks."""
    fixture = _load_fixture()
    neg_bnd = _negative_and_boundary_cases(fixture)
    assert tuple(c["case_id"] for c in neg_bnd) == NEGATIVE_AND_BOUNDARY_CASE_IDS
    assert sum(1 for c in neg_bnd if c["kind"] == "negative") == 8
    assert sum(1 for c in neg_bnd if c["kind"] == "boundary") == 3
    assert set(fixture["observed_outcomes"]) == {c["case_id"] for c in fixture["cases"]}

    for case in neg_bnd:
        cid = case["case_id"]
        assert case["expected"] is not case["observed"], cid
        assert set(case["expected"]) != set(case["observed"]), cid
        assert case["preconditions"]["read_only"] is True, cid
        assert case["preconditions"]["live_operations_allowed"] is False, cid
        assert case["preconditions"]["network_access"] == "disabled", cid
        assert case["expected"]["live_pass_claimed"] is False, cid
        assert case["observed"]["live_pass_claimed"] is False, cid
        assert case["observed"]["live_operations_executed"] == 0, cid
        assert case["failure_state"]["apply_blocked"] is True, cid
        assert case["failure_state"]["live_operations_executed"] == 0, cid


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_matches_expected_and_observed(case_id: str) -> None:
    """Replay every negative/boundary case and assert parity across expected, failure_state, and observed."""
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    envelope = _build_replay_envelope(fixture, case)

    assert envelope["synthetic_only"] is True
    assert envelope["live_pass"] is False

    expected = envelope["expected"]
    failure_state = envelope["failure_state"]
    obs = envelope["observed"]
    fixture_obs = obs["fixture_observed"]
    ledger_entry = obs["ledger_entry"]
    replayed = obs["replayed"]

    assert replayed["disposition"] == expected["disposition"] == fixture_obs["disposition"]
    assert replayed["disposition"] == ledger_entry["expected"]["disposition"]
    assert replayed["disposition"] == ledger_entry["observed_outcome"]["disposition"]
    assert replayed["rejected"] is failure_state["rejected"] is ledger_entry["failure_state"]["rejected"]
    assert fixture_obs["read_only_enforced"] is ledger_entry["observed_outcome"]["read_only_enforced"] is True
    assert fixture_obs["live_pass_claimed"] is ledger_entry["observed_outcome"]["live_pass_claimed"] is False
    assert fixture_obs["live_operations_executed"] == ledger_entry["observed_outcome"]["live_operations_executed"] == 0

    if replayed["mode"] == "transitions":
        assert (
            replayed["transition_results"]
            == expected["transition_results"]
            == fixture_obs["transition_results"]
            == ledger_entry["expected"]["transition_results"]
            == ledger_entry["observed_outcome"]["transition_results"]
        )
    else:
        assert (
            replayed["lint_errors"]
            == expected["lint_errors"]
            == fixture_obs["lint_errors"]
            == ledger_entry["expected"]["lint_errors"]
            == ledger_entry["observed_outcome"]["lint_errors"]
        )
        if "separation_error" in expected:
            assert (
                replayed["separation_error"]
                == expected["separation_error"]
                == fixture_obs["separation_error"]
                == ledger_entry["expected"]["separation_error"]
                == ledger_entry["observed_outcome"]["separation_error"]
            )
        else:
            assert replayed["separation_error"] is None

    if expected["disposition"] == "refused":
        assert replayed["rejected"] is True
        assert fixture_obs["status"] == ledger_entry["observed_outcome"]["status"] == "synthetic_offline_refusal"
    else:
        assert replayed["rejected"] is False
        assert fixture_obs["status"] in {"synthetic_offline_pass", "not_live_pass"}


def test_lint_rejects_missing_alternatives_broken_chains_and_cycles() -> None:
    """Verify lint rejects empty/omitted alternatives, dangling supersedes, 2-node & self cycles."""
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    baseline = _replay_case_offline(fixture, by_id["ADR-01-POS-BASELINE-THREE-ADRS-VALID"])
    assert baseline["lint_errors"] == []

    expected_lint_cases = {
        "ADR-05-NEG-MISSING-ALTERNATIVES-EMPTY-LIST": ["ADR-9001: missing_alternatives"],
        "ADR-06-NEG-MISSING-ALTERNATIVES-KEY-OMITTED": ["ADR-9002: missing_alternatives"],
        "ADR-07-NEG-BROKEN-SUPERSEDES-CHAIN": ["ADR-9003: broken_supersedes_chain:ADR-9999"],
        "ADR-08-NEG-SUPERSEDES-CYCLE": [
            "supersedes_cycle:ADR-9004<->ADR-9005",
            "supersedes_cycle:ADR-9005<->ADR-9004",
        ],
        "ADR-09-NEG-INVALID-STATUS": ["ADR-9006: invalid_status"],
        "ADR-10-NEG-COMBINED-LINT-FAILURES": [
            "ADR-9007: broken_supersedes_chain:ADR-9998",
            "ADR-9007: invalid_status",
            "ADR-9007: missing_alternatives",
        ],
        "ADR-14-BND-SELF-SUPERSEDES-CYCLE": ["supersedes_cycle:ADR-9010<->ADR-9010"],
    }
    for case_id, expected_errors in expected_lint_cases.items():
        replayed = _replay_case_offline(fixture, by_id[case_id])
        assert replayed["lint_errors"] == expected_errors, case_id
        assert replayed["disposition"] == "refused", case_id
        assert replayed["rejected"] is True, case_id


def test_disallowed_transitions_and_combined_licensing_privileges_refused() -> None:
    """Verify rubric-violating transitions and combined licensing+privileges ADRs are refused."""
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    pos_transitions = _replay_case_offline(fixture, by_id["ADR-04-POS-STATUS-TRANSITIONS-RUBRIC"])
    assert pos_transitions["transition_results"] == ["accepted", "accepted", "accepted"]
    assert pos_transitions["rejected"] is False

    neg_transitions = _replay_case_offline(fixture, by_id["ADR-11-NEG-DISALLOWED-STATUS-TRANSITIONS"])
    assert neg_transitions["transition_results"] == [
        "refused:transition_outside_rubric",
        "refused:transition_outside_rubric",
        "refused:missing_acceptance_requirements",
        "refused:missing_superseding_adr_reference",
        "refused:missing_rejection_requirements",
    ]
    assert neg_transitions["rejected"] is True
    assert neg_transitions["disposition"] == "refused"

    pos_sep = _replay_case_offline(fixture, by_id["ADR-03-POS-SEPARATE-LICENSING-AND-PRIVILEGE-ADRS"])
    assert pos_sep["lint_errors"] == []
    assert pos_sep["separation_error"] is None
    assert pos_sep["rejected"] is False

    neg_sep = _replay_case_offline(fixture, by_id["ADR-12-NEG-COMBINED-LICENSING-AND-PRIVILEGES-REFUSED"])
    assert neg_sep["lint_errors"] == []
    assert neg_sep["separation_error"] == "combined_licensing_and_privileges_refused"
    assert neg_sep["rejected"] is True
    assert neg_sep["disposition"] == "refused"


def test_boundary_null_date_and_unsupported_platform_permission_not_live_pass() -> None:
    """Proposed null decision_date passes lint; unsupported platform & missing perms never claim live pass."""
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture)

    null_date_case = by_id["ADR-13-BND-PROPOSED-NULL-DECISION-DATE-VALID"]
    assert null_date_case["input"]["adrs"][0]["status"] == "proposed"
    assert null_date_case["input"]["adrs"][0]["decision_date"] is None
    assert null_date_case["expected"]["null_decision_date_allowed_while_proposed"] is True
    null_date_replayed = _replay_case_offline(fixture, null_date_case)
    assert null_date_replayed["lint_errors"] == []
    assert null_date_replayed["disposition"] == "accepted"

    boundary = by_id["ADR-15-BND-UNSUPPORTED-PLATFORM-AND-MISSING-PERMISSIONS-NOT-LIVE-PASS"]
    envelope = _build_replay_envelope(fixture, boundary)
    assert envelope["synthetic_only"] is True
    assert envelope["live_pass"] is False

    pre = envelope["input"]["preconditions"]
    assert pre["unsupported_platforms"] == ["windows_unverified_offline_runner"]
    assert pre["missing_permissions"] == ["write:repo_protected_branch"]
    assert pre["compute_opt_in"] is False
    assert pre["passive_discovery_only"] is True

    assert envelope["expected"]["unsupported_platforms_status"] == "not_run"
    assert envelope["expected"]["missing_permissions_status"] == "blocked_without_permission"
    assert envelope["expected"]["live_pass_claimed"] is False

    assert envelope["failure_state"]["apply_blocked"] is True
    assert envelope["failure_state"]["reason"] == "unsupported_platform_and_missing_permission_boundary"

    obs = envelope["observed"]["fixture_observed"]
    ledger_obs = envelope["observed"]["ledger_entry"]["observed_outcome"]
    assert obs["status"] == ledger_obs["status"] == "not_live_pass"
    assert obs["live_pass_claimed"] is ledger_obs["live_pass_claimed"] is False
    assert obs["unsupported_platforms_status"] == ledger_obs["unsupported_platforms_status"] == "not_run"
    assert (
        obs["missing_permissions_status"]
        == ledger_obs["missing_permissions_status"]
        == "blocked_without_permission"
    )
    assert envelope["observed"]["replayed"]["lint_errors"] == []


def test_replay_is_pure_and_leaves_fixture_unmodified() -> None:
    """Offline replay across all negative and boundary cases leaves the fixture file untouched."""
    before_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    for case in _negative_and_boundary_cases(fixture):
        _build_replay_envelope(fixture, case)

    assert fixture == snapshot
    after_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert before_digest == after_digest
