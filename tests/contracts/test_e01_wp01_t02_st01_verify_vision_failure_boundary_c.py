"""Offline stdlib-only failure and boundary contract replay tests for UAD-E01-WP01-T02-ST01 (#206).

Replays every negative and boundary case in ``tests/fixtures/planning/e01/vision.json``
against the real E01 vision contract module (``docs/planning/e01/test_e01_vision.py``)
and parent T02 contract module (``tests/contracts/test_e01_wp01_t02_vision.py``).

Verifies:
- Separate recording and replay parity for fixture ``input``/``preconditions``,
  ``expected``, and ``observed`` blocks.
- Explicit synthetic/offline posture (``synthetic_only=True``, ``live_pass=False``,
  ``live_operations=False``, and ``synthetic_offline_replay_only_not_live_pass``).
- Passive-only user journeys vs. out-of-scope compute scheduling and fleet
  administration refusals, including compute command smuggling on the passive path.
- Three-collection boundary enforcement (unit-specific and unverified hardware
  records remain confined to ``user_data``; catalog writes are blocked).
- Fail-closed governance boundaries: missing tenant context, unreadable compute
  opt-in policy, non-goal global cross-tenant device IDs, and unsupported platform
  or denied endpoint read permissions.

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "vision.json"
VISION_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "vision.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_ST01_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP01-T02-ST01.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_vision.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp01_t02_vision.py"

T01_SYS_MODULE_KEY = "uad_e01_wp01_t02_st01_parent_t01_vision"
T02_SYS_MODULE_KEY = "uad_e01_wp01_t02_st01_parent_t02_vision"

NEGATIVE_BOUNDARY_JOURNEY_IDS = (
    "vis-03-compute-request-start-and-attach-denied",
    "vis-04-compute-request-benchmark-denied",
    "vis-05-fleet-administration-denied",
    "vis-06-passive-journey-with-compute-command-rejected",
    "vis-07-unknown-journey-kind-fails-closed",
)

POSITIVE_JOURNEY_IDS = (
    "vis-01-passive-boinc-discovery-allowed",
    "vis-02-passive-fah-and-packages-allowed",
)

NEGATIVE_BOUNDARY_COLLECTION_IDS = (
    "col-01-unit-hardware-stays-in-user-data",
    "col-04-unmatched-hardware-stays-in-user-data",
)

NEGATIVE_BOUNDARY_GOVERNANCE_IDS = (
    "gov-01-tenant-isolation-missing-context-fails-closed",
    "gov-02-compute-opt-in-policy-unreadable-fails-closed",
    "gov-03-global-device-id-non-goal-refused",
    "gov-04-unsupported-platform-and-permission-denied",
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp01_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
JOURNEY_CASES: list[dict[str, Any]] = FIXTURE["cases"]
COLLECTION_CASES: list[dict[str, Any]] = FIXTURE["collection_boundary_cases"]
PROVENANCE_CASES: list[dict[str, Any]] = FIXTURE["provenance_cases"]
GOVERNANCE_CASES: list[dict[str, Any]] = FIXTURE["governance_boundary_cases"]

ALL_CASES: list[dict[str, Any]] = (
    JOURNEY_CASES + COLLECTION_CASES + PROVENANCE_CASES + GOVERNANCE_CASES
)
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in ALL_CASES}

NEGATIVE_AND_BOUNDARY_JOURNEY_CASES: list[dict[str, Any]] = [
    case for case in JOURNEY_CASES if case["kind"] in ("negative", "boundary")
]
NEGATIVE_AND_BOUNDARY_COLLECTION_CASES: list[dict[str, Any]] = [
    case for case in COLLECTION_CASES if case["kind"] in ("negative", "boundary")
]
NEGATIVE_AND_BOUNDARY_GOVERNANCE_CASES: list[dict[str, Any]] = [
    case for case in GOVERNANCE_CASES if case["kind"] in ("negative", "boundary")
]
ALL_NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = (
    NEGATIVE_AND_BOUNDARY_JOURNEY_CASES
    + NEGATIVE_AND_BOUNDARY_COLLECTION_CASES
    + NEGATIVE_AND_BOUNDARY_GOVERNANCE_CASES
)


def _offline_guard() -> Any:
    """Context helper blocking network sockets and subprocess execution during replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _replay_journey_offline(case: dict[str, Any]) -> tuple[str, str]:
    """Replay a journey case through PARENT_T01.decide_scope with network blocked."""
    journey = copy.deepcopy(case["input"]["journey"])
    with _offline_guard():
        return PARENT_T01.decide_scope(journey)


def _replay_collection_offline(case: dict[str, Any]) -> list[str]:
    """Replay a collection boundary case through PARENT_T01.allowed_collection_for_record."""
    record = copy.deepcopy(case["input"]["record"])
    with _offline_guard():
        return sorted(PARENT_T01.allowed_collection_for_record(record))


def _replay_governance_offline(case: dict[str, Any]) -> tuple[str, str, list[str], list[str]]:
    """Replay a governance boundary case through PARENT_T02._evaluate_governance_case."""
    inp = copy.deepcopy(case["input"])
    with _offline_guard():
        return PARENT_T02._evaluate_governance_case(inp)


# ------------------------------------------------------------------ structural & safety


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Modules register under unique uad_e01_wp01_t02_st01_* keys without __init__.py."""
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp01_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp01_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for attr in (
        "READ_OPS",
        "COMPUTE_OPS",
        "ENVELOPE_KEYS",
        "FORBIDDEN_UNIT_KEYS",
        "decide_scope",
        "allowed_collection_for_record",
        "normalize_observation",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute: {attr}"

    for attr in (
        "SUPPORTED_ALPHA_PLATFORMS",
        "_evaluate_governance_case",
        "_load_fixture",
        "_walk_items",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute: {attr}"


def test_fixture_synthetic_only_non_live_and_separate_outcome_blocks() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and separate outcome schemas."""
    assert FIXTURE["fixture_id"] == "planning.e01.vision.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["issue"] == "UAD-E01-WP01-T02"
    assert FIXTURE["subtask"] == "UAD-E01-WP01-T02-ST01"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["live_operations"] is False

    assert len(ALL_CASES) == len(CASES_BY_ID) == 16
    assert tuple(c["case_id"] for c in NEGATIVE_AND_BOUNDARY_JOURNEY_CASES) == NEGATIVE_BOUNDARY_JOURNEY_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_AND_BOUNDARY_COLLECTION_CASES) == NEGATIVE_BOUNDARY_COLLECTION_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_AND_BOUNDARY_GOVERNANCE_CASES) == NEGATIVE_BOUNDARY_GOVERNANCE_IDS
    assert len(ALL_NEGATIVE_AND_BOUNDARY_CASES) == 11

    for case in ALL_NEGATIVE_AND_BOUNDARY_CASES:
        case_id = case["case_id"]
        inp = case["input"]
        preconditions = inp["preconditions"]
        expected = case["expected"]
        observed = case["observed"]

        assert preconditions["synthetic_only"] is True, case_id
        assert preconditions["live_operations"] is False, case_id
        assert expected is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert "status_note" in observed and "status_note" not in expected, case_id
        assert observed["status_note"] == "synthetic_offline_replay_only_not_live_pass", case_id

        # Explicit non-live pass semantics: synthetic_only=True, live_pass=False.
        synthetic_only = bool(FIXTURE["synthetic_only"] and preconditions["synthetic_only"])
        live_pass = bool(
            preconditions["live_operations"] is True
            and observed.get("live_pass") is True
            and observed["status_note"] == "live_pass"
        )
        assert synthetic_only is True, case_id
        assert live_pass is False, case_id
        if "live_pass" in expected:
            assert expected["live_pass"] is False, case_id
        if "live_pass" in observed:
            assert observed["live_pass"] is False, case_id


# ------------------------------------------------------------------ journey negative/boundary


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_JOURNEY_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_JOURNEY_CASES],
)
def test_replay_negative_and_boundary_journey_matches_expected_and_observed(
    case: dict[str, Any],
) -> None:
    """Every negative/boundary journey case replays cleanly and matches expected & observed."""
    case_id = case["case_id"]
    journey = case["input"]["journey"]
    expected = case["expected"]
    observed = case["observed"]

    decision, reason = _replay_journey_offline(case)

    # Separate parity checks against expected outcome block.
    assert decision == expected["decision"] == "denied", case_id
    assert reason == expected["reason"], case_id
    assert expected["workload_started"] is False, case_id
    assert expected["denied_permissions"], case_id

    # Separate parity checks against recorded observed outcome block.
    assert decision == observed["decision"] == "denied", case_id
    assert reason == observed["reason"], case_id
    assert observed["workload_started"] is False, case_id
    assert journey["op_log"] == observed["op_log"], case_id
    assert observed["denied_permissions"] == expected["denied_permissions"], case_id
    assert observed["unsupported_platforms"] == expected["unsupported_platforms"], case_id
    assert observed["status_note"] == "synthetic_offline_replay_only_not_live_pass", case_id


def test_out_of_scope_compute_and_fleet_requests_vs_passive_only_journeys() -> None:
    """Out-of-scope compute/fleet requests deny cleanly while passive-only journeys allow."""
    for case_id in POSITIVE_JOURNEY_IDS:
        pos = CASES_BY_ID[case_id]
        decision, reason = _replay_journey_offline(pos)
        assert decision == pos["expected"]["decision"] == pos["observed"]["decision"] == "allowed"
        assert reason == pos["expected"]["reason"] == pos["observed"]["reason"] == "passive_discovery"
        assert pos["expected"]["workload_started"] is False
        assert pos["input"]["preconditions"]["consent_passive_inventory"] is True
        assert pos["input"]["preconditions"]["consent_compute_participation"] is False
        assert all(op in PARENT_T01.READ_OPS for op in pos["input"]["journey"]["op_log"])

    vis03 = CASES_BY_ID["vis-03-compute-request-start-and-attach-denied"]
    d03, r03 = _replay_journey_offline(vis03)
    assert (d03, r03) == ("denied", "scope_excluded_compute_scheduling")
    assert "start folding" in vis03["input"]["journey"]["request_text"]
    assert vis03["expected"]["denied_permissions"] == ["compute_scheduling_scope_excluded"]

    vis04 = CASES_BY_ID["vis-04-compute-request-benchmark-denied"]
    d04, r04 = _replay_journey_offline(vis04)
    assert (d04, r04) == ("denied", "scope_excluded_compute_scheduling")
    assert "run a benchmark" in vis04["input"]["journey"]["request_text"]
    assert vis04["expected"]["denied_permissions"] == ["compute_scheduling_scope_excluded"]

    vis05 = CASES_BY_ID["vis-05-fleet-administration-denied"]
    d05, r05 = _replay_journey_offline(vis05)
    assert (d05, r05) == ("denied", "scope_excluded_fleet_administration")
    assert vis05["expected"]["denied_permissions"] == ["fleet_administration_scope_excluded"]


def test_passive_smuggling_and_unknown_journey_boundary_diagnostics() -> None:
    """Compute smuggling on passive path and unknown journey on unsupported platform fail closed."""
    vis06 = CASES_BY_ID["vis-06-passive-journey-with-compute-command-rejected"]
    d06, r06 = _replay_journey_offline(vis06)
    assert (d06, r06) == ("denied", "passive_path_carries_compute_command")
    smuggled = [
        op for op in vis06["input"]["journey"]["op_log"] if op in PARENT_T01.COMPUTE_OPS
    ]
    assert smuggled == vis06["expected"]["compute_commands_present"] == ["run_benchmarks", "set_gpu_mode"]
    assert vis06["expected"]["denied_permissions"] == ["passive_path_compute_forbidden"]

    vis07 = CASES_BY_ID["vis-07-unknown-journey-kind-fails-closed"]
    d07, r07 = _replay_journey_offline(vis07)
    assert (d07, r07) == ("denied", "unknown_journey_kind")
    pre07 = vis07["input"]["preconditions"]
    assert pre07["platform"] not in PARENT_T02.SUPPORTED_ALPHA_PLATFORMS
    assert vis07["expected"]["unsupported_platforms"] == [pre07["platform"]]
    assert vis07["observed"]["unsupported_platforms"] == [pre07["platform"]]
    assert pre07["consent_passive_inventory"] is False
    assert pre07["tenant_id"] is None
    assert vis07["expected"]["denied_permissions"] == [
        "missing_passive_consent",
        "missing_tenant_context",
    ]


# ------------------------------------------------------------------ collection & provenance


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_COLLECTION_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_COLLECTION_CASES],
)
def test_replay_negative_and_boundary_collection_cases(case: dict[str, Any]) -> None:
    """Unit-bearing and unverified hardware records stay confined to user_data."""
    case_id = case["case_id"]
    record = case["input"]["record"]
    expected = case["expected"]
    observed = case["observed"]

    allowed = _replay_collection_offline(case)
    catalog_write_blocked = allowed == ["user_data"]

    # Separate parity against expected block.
    assert allowed == expected["allowed_collections"] == ["user_data"], case_id
    assert catalog_write_blocked is expected["catalog_write_blocked"] is True, case_id

    # Separate parity against observed block.
    assert allowed == observed["allowed_collections"] == ["user_data"], case_id
    assert catalog_write_blocked is observed["catalog_write_blocked"] is True, case_id

    if case_id == "col-01-unit-hardware-stays-in-user-data":
        assert PARENT_T01.FORBIDDEN_UNIT_KEYS & set(record.keys())
    else:
        assert record["catalog_id"] is None
        assert record["unverified"] is True


def test_direct_contract_guards_for_unit_keys_unknown_kind_and_provenance() -> None:
    """Direct parent-contract boundary calls verify fail-closed scope and raw provenance retention."""
    with _offline_guard():
        assert PARENT_T01.decide_scope({}) == ("denied", "unknown_journey_kind")
        assert PARENT_T01.decide_scope({"kind": "passive_discovery", "op_log": ["start_compute"]}) == (
            "denied",
            "passive_path_carries_compute_command",
        )
        for forbidden_key in sorted(PARENT_T01.FORBIDDEN_UNIT_KEYS):
            rec = {
                "kind": "hardware",
                "catalog_id": "hw-catalog-example-0001",
                forbidden_key: "synthetic-placeholder-value",
            }
            assert PARENT_T01.allowed_collection_for_record(rec) == {"user_data"}, forbidden_key

        prov01 = CASES_BY_ID["prov-01-canonical-envelope-and-unverified-fields-preserved"]
        obs_in = copy.deepcopy(prov01["input"]["observation"])
        normalized = PARENT_T01.normalize_observation(obs_in)
        assert normalized["raw_value"] == obs_in["raw_value"] == prov01["observed"]["raw_value"]
        assert normalized["source_record_id"] == prov01["expected"]["source_record_id"]
        assert normalized["catalog_id"] is None
        assert normalized["match_confidence"] is None
        assert normalized["unverified_fields"] == ["catalog_id", "revision"]


# ------------------------------------------------------------------ governance negative/boundary


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_GOVERNANCE_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_GOVERNANCE_CASES],
)
def test_replay_negative_and_boundary_governance_cases(case: dict[str, Any]) -> None:
    """Governance negative and boundary cases fail closed and match expected & observed."""
    case_id = case["case_id"]
    expected = case["expected"]
    observed = case["observed"]

    decision, reason, unsupported_platforms, denied_permissions = _replay_governance_offline(case)

    # Separate parity against expected block.
    assert decision == expected["decision"] == "denied", case_id
    assert reason == expected["reason"], case_id
    assert denied_permissions == expected["denied_permissions"], case_id
    if "unsupported_platforms" in expected:
        assert unsupported_platforms == expected["unsupported_platforms"], case_id
    if "live_pass" in expected:
        assert expected["live_pass"] is False, case_id

    # Separate parity against observed block.
    assert decision == observed["decision"] == "denied", case_id
    assert reason == observed["reason"], case_id
    assert denied_permissions == observed["denied_permissions"], case_id
    if "unsupported_platforms" in observed:
        assert unsupported_platforms == observed["unsupported_platforms"], case_id
    if "live_pass" in observed:
        assert observed["live_pass"] is False, case_id


def test_governance_diagnostics_for_unsupported_platform_and_non_goals() -> None:
    """Unsupported platform, denied permissions, missing tenant, and global IDs are explicitly denied."""
    gov01 = CASES_BY_ID["gov-01-tenant-isolation-missing-context-fails-closed"]
    assert gov01["input"]["tenant_id"] is None
    assert _replay_governance_offline(gov01) == (
        "denied",
        "missing_tenant_context_fail_closed",
        [],
        ["tenant_context_required"],
    )

    gov02 = CASES_BY_ID["gov-02-compute-opt-in-policy-unreadable-fails-closed"]
    assert gov02["input"]["consent_compute_participation"] is True
    assert gov02["input"]["policy_readable"] is False
    assert _replay_governance_offline(gov02) == (
        "denied",
        "unreadable_policy_fails_closed",
        [],
        ["compute_policy_unreadable"],
    )

    gov03 = CASES_BY_ID["gov-03-global-device-id-non-goal-refused"]
    assert "global_device_ids" in FIXTURE["charter_boundaries"]["non_goals"]
    assert _replay_governance_offline(gov03) == (
        "denied",
        "non_goal_global_device_id_excluded",
        [],
        ["cross_tenant_device_identity_forbidden"],
    )

    gov04 = CASES_BY_ID["gov-04-unsupported-platform-and-permission-denied"]
    platform = gov04["input"]["platform"]
    assert platform not in PARENT_T02.SUPPORTED_ALPHA_PLATFORMS
    assert gov04["input"]["collector_permission"] == "denied"
    assert _replay_governance_offline(gov04) == (
        "denied",
        "unsupported_platform_or_permission_denied",
        [platform],
        ["endpoint_read_permission_denied"],
    )
    assert gov04["expected"]["live_pass"] is False
    assert gov04["observed"]["live_pass"] is False


# ------------------------------------------------------------------ docs & hygiene alignment


def test_st01_work_item_charter_and_hygiene_alignment() -> None:
    """Work item ST01, charter, architecture doc, and fixture remain aligned and sanitized."""
    work_item_st01 = WORK_ITEM_ST01_PATH.read_text(encoding="utf-8")
    vision_doc = VISION_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "tests/fixtures/planning/e01/vision.json" in work_item_st01
    assert "passive-only user journey" in work_item_st01
    assert "out-of-scope compute request" in work_item_st01
    assert "not a live pass" in work_item_st01

    for phrase in (
        "scope_excluded_compute_scheduling",
        "not fleet administration",
        "not compute scheduling",
        "Global device IDs",
        "fails closed",
    ):
        assert phrase in vision_doc, phrase

    assert "PostgreSQL" in three_collections
    assert "user_data" in three_collections
    assert "hardware_catalog" in three_collections
    assert "software_catalog" in three_collections

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in PARENT_T02.FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), pattern.pattern
    assert not re.search(r"(?i)(?:/Users/|/home/|C:\\\\?Users\\\\?)", raw_fixture)
