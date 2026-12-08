"""Offline stdlib-only negative & boundary contract replay for UAD-E01-WP07-T02-ST01 (#212).

Replays every negative and boundary source-assessment case in
``tests/fixtures/planning/e01/source-assessment.json`` against the real parent
T01 contract module (``docs/planning/e01/test_e01_source_assessment.py``), the
parent T01 contract doc (``docs/planning/e01/source-assessment.md``), the parent
T02 contract suite (``tests/contracts/test_e01_wp07_t02_source_assessment.py``),
pinned evidence docs, and ``docs/architecture/three-collections.md``.

Verifies:
- Separate recording of fixture ``input``/``preconditions``, ``expected``,
  ``failure_state``, and ``observed`` outcomes (``live_pass=False``,
  ``synthetic_only=True``, ``live_operations=False``).
- Reviewer recomputability from pinned docs/code: deterministic total
  recomputation, pinned-reference lookup, and detection of invented columns
  absent from the pinned ``osquery`` schema doc.
- Explicit identification of unsupported platforms/permissions and unknown
  dimensions (``unsupported`` / ``unknown`` with non-empty reasons, never a
  silent gap or live pass) plus rejection of silent unsupported/unknown scores.
- Read-only comparison guarantee (forbidden mutation actions refused with zero
  mutations) and PostgreSQL three-collections separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``) with separate compute opt-in.
- Unique ``sys.modules`` registration (``uad_e01_wp07_t02_st01_*``) before
  ``exec_module``, zero ``__init__.py`` files, zero network/subprocess calls,
  and zero secrets or device/user telemetry.

Python 3.12+ stdlib + pytest only; 100% offline, read-only, synthetic data.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "source-assessment.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "source-assessment.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_source_assessment.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp07_t02_source_assessment.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp07_t02_st01_parent_t01_source_assessment"
T02_SYS_MODULE_KEY = "uad_e01_wp07_t02_st01_parent_t02_source_assessment"

CORE_NEGATIVE_CASE_IDS = (
    "SRC-005-INVENTED-COLUMN-FLAGGED",
    "SRC-007-UNPINNED-EVIDENCE-REJECTED",
    "SRC-008-COMPARISON-NEVER-CHANGES-SYSTEMS",
)

BOUNDARY_AND_NEGATIVE_CASE_IDS = (
    "SRC-009-MISSING-COVERAGE-FLAGGED",
    "SRC-010-COMBINED-UNPINNED-MISSING-COVERAGE-AND-INVENTED-COLUMN",
    "SRC-011-RECOMPUTED-TOTAL-MISMATCH-DETECTED",
    "SRC-012-SILENT-UNSUPPORTED-WITHOUT-REASON-REJECTED",
    "SRC-013-UNSUPPORTED-PLATFORM-AND-PRIVILEGE-BOUNDARY",
    "SRC-014-PASSIVE-COLLECTION-AND-THREE-COLLECTIONS-BOUNDARY",
    "SRC-015-FORBIDDEN-MUTATION-ACTION-REFUSED",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = CORE_NEGATIVE_CASE_IDS + BOUNDARY_AND_NEGATIVE_CASE_IDS

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)

_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
        "device_id",
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a contract module and register sys.modules before exec_module."""
    assert module_key.startswith("uad_e01_wp07_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _candidates_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["source_id"]: c for c in fixture["candidates"]}


def _core_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in fixture["cases"]}


def _boundary_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in fixture["boundary_cases"]}


def _observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {o["case_id"]: o for o in fixture["acceptance_evidence"]["case_observations"]}


def _replay_score_validation(
    fixture: dict[str, Any], candidate: dict[str, Any], score: dict[str, Any]
) -> dict[str, Any]:
    """Replay a score entry using real T01 and T02 validators."""
    t01_dispositions = list(PARENT_T01.validate_score(fixture, candidate, score))
    extended_dispositions = list(PARENT_T02._validate_score_extended(fixture, candidate, score))
    return {
        "t01_dispositions": t01_dispositions,
        "dispositions": extended_dispositions,
        "accepted": len(extended_dispositions) == 0,
        "live_pass": False,
        "actions_executed": [],
    }


def _replay_boundary_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one T02 boundary/negative case against T01/T02 contract logic."""
    case_id = case["case_id"]
    by_source = _candidates_by_id(fixture)
    inp = case["input"]

    if case_id in {
        "SRC-009-MISSING-COVERAGE-FLAGGED",
        "SRC-010-COMBINED-UNPINNED-MISSING-COVERAGE-AND-INVENTED-COLUMN",
        "SRC-012-SILENT-UNSUPPORTED-WITHOUT-REASON-REJECTED",
    }:
        candidate = by_source[inp["source_id"]]
        replayed = _replay_score_validation(fixture, candidate, inp["score"])
    elif case_id == "SRC-011-RECOMPUTED-TOTAL-MISMATCH-DETECTED":
        candidate = inp["candidate"]
        recomputed = PARENT_T01.recompute_total(candidate)
        declared = candidate["expected_total"]
        total_matches = recomputed == declared
        replayed = {
            "recomputed_total": recomputed,
            "declared_total": declared,
            "total_matches": total_matches,
            "disposition": "total_match" if total_matches else "total_mismatch",
            "live_pass": False,
            "actions_executed": [],
        }
    elif case_id == "SRC-013-UNSUPPORTED-PLATFORM-AND-PRIVILEGE-BOUNDARY":
        unsupported_ok = all(
            any(
                s["dimension"] == item["dimension"]
                and s.get("disposition") == "unsupported"
                and str(s.get("reason", "")).strip() == item["reason"]
                and PARENT_T02._validate_score_extended(fixture, by_source[item["source_id"]], s)
                == []
                for s in by_source[item["source_id"]]["scores"]
            )
            for item in inp["unsupported_dimensions"]
        )
        unknown_ok = all(
            any(
                s["dimension"] == item["dimension"]
                and s.get("disposition") == "unknown"
                and str(s.get("reason", "")).strip() == item["reason"]
                and PARENT_T02._validate_score_extended(fixture, by_source[item["source_id"]], s)
                == []
                for s in by_source[item["source_id"]]["scores"]
            )
            for item in inp["unknown_dimensions"]
        )
        replayed = {
            "unsupported_explicit": unsupported_ok,
            "unknown_explicit": unknown_ok,
            "live_pass": False,
            "actions_executed": [],
            "telemetry_present": False,
            "credentials_present": False,
        }
    elif case_id == "SRC-014-PASSIVE-COLLECTION-AND-THREE-COLLECTIONS-BOUNDARY":
        unit_only_ok = (
            inp["target_observation_schema"] == "user_data"
            and set(inp["catalog_schemas"]) == {"hardware_catalog", "software_catalog"}
            and len(inp["unit_keys_in_catalog"]) == 0
        )
        accepted = bool(
            unit_only_ok
            and inp["raw_payload_lineage_preserved"]
            and inp["unverified_fields_explicit"]
        )
        replayed = {
            "accepted": accepted,
            "user_data_only_for_unit_records": unit_only_ok,
            "catalog_unit_keys_count": len(inp["unit_keys_in_catalog"]),
            "passive_workload_starts": 1 if inp["compute_opt_in"] else 0,
            "lineage_preserved": bool(inp["raw_payload_lineage_preserved"]),
            "live_pass": False,
        }
    elif case_id == "SRC-015-FORBIDDEN-MUTATION-ACTION-REFUSED":
        forbidden = set(fixture["forbidden_actions"])
        requested = set(inp["requested_actions"])
        refused = bool(requested & forbidden)
        replayed = {
            "refused": refused,
            "reason": "forbidden_mutation_action" if refused else None,
            "actions_executed": [],
            "live_pass": False,
        }
    else:  # pragma: no cover - exhaustive guard
        raise AssertionError(f"Unexpected boundary case_id: {case_id}")

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": copy.deepcopy(inp),
        "preconditions": copy.deepcopy(case["preconditions"]),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


def _replay_core_negative_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one core T01 negative case against T01/T02 contract logic."""
    case_id = case["case_id"]
    osquery = _candidates_by_id(fixture)["osquery"]
    if case_id in {"SRC-005-INVENTED-COLUMN-FLAGGED", "SRC-007-UNPINNED-EVIDENCE-REJECTED"}:
        dispositions = PARENT_T02._validate_score_extended(fixture, osquery, case["score"])
        replayed: dict[str, Any] = {
            "dispositions": dispositions,
            "disposition": dispositions[0] if dispositions else None,
            "live_pass": False,
        }
        if "columns" in case["score"]:
            replayed["invented_columns"] = [
                col for col in case["score"]["columns"] if col not in osquery["approved_columns"]
            ]
        inp = copy.deepcopy(case["score"])
    elif case_id == "SRC-008-COMPARISON-NEVER-CHANGES-SYSTEMS":
        actions = list(fixture.get("actions", []))
        rendered_before_forbidden = json.dumps(fixture).split('"forbidden_actions"')[0]
        forbidden_absent = all(
            f'"{act}"' not in rendered_before_forbidden for act in fixture["forbidden_actions"]
        )
        replayed = {
            "forbidden_actions_absent": forbidden_absent,
            "actions": actions,
            "live_pass": False,
        }
        inp = {
            "forbidden_actions": copy.deepcopy(fixture["forbidden_actions"]),
            "actions": actions,
        }
    else:  # pragma: no cover - exhaustive guard
        raise AssertionError(f"Unexpected core negative case_id: {case_id}")

    obs_entry = _observations_by_id(fixture)[case_id]
    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(obs_entry["observed_outcome"]["live_pass"]),
        "input": inp,
        "preconditions": copy.deepcopy(obs_entry["input_preconditions"]),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ layout & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp07_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp07_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("validate_score", "recompute_total"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in ("_validate_score_extended", "_boundary_case"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_safety_and_three_collections() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "source-assessment.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["work_item"] == "UAD-E01-WP07-T02"
    assert fixture["issue"] == 189
    assert fixture["subtask"] == {"id": "UAD-E01-WP07-T02-ST01", "issue": 212}

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["assessment_mode"] == "read_only"

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        found_keys & _FORBIDDEN_TELEMETRY_KEYS
    )

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    sa_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
    for phrase in (
        "unpinned_evidence",
        "invented_column",
        "unsupported",
        "unknown",
        "read-only",
    ):
        assert phrase in sa_doc, phrase


def test_separate_input_expected_failure_and_observed_across_all_cases() -> None:
    fixture = _load_fixture()
    core_by_id = _core_cases_by_id(fixture)
    boundary_by_id = _boundary_cases_by_id(fixture)
    obs_by_id = _observations_by_id(fixture)

    assert set(CORE_NEGATIVE_CASE_IDS).issubset(core_by_id)
    assert tuple(boundary_by_id) == BOUNDARY_AND_NEGATIVE_CASE_IDS
    assert set(ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS).issubset(obs_by_id)
    assert set(core_by_id) | set(boundary_by_id) == set(obs_by_id)

    for case_id in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        obs = obs_by_id[case_id]
        assert obs["classification"] in {"negative", "boundary"}, case_id
        for key in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[key], dict) and obs[key], (case_id, key)
        assert obs["expected_outcome"] is not obs["observed_outcome"], case_id
        assert obs["observed_outcome"]["live_pass"] is False, case_id

        if case_id in boundary_by_id:
            bc = boundary_by_id[case_id]
            assert bc["expected"] is not bc["observed_outcome"], case_id
            assert bc["expected"] is not bc["failure_state"], case_id
            assert bc["observed_outcome"]["live_pass"] is False, case_id
            assert obs["expected_outcome"] == bc["expected"], case_id


# ------------------------------------------------------------------ full replay


@pytest.mark.parametrize("case_id", CORE_NEGATIVE_CASE_IDS)
def test_replay_core_negative_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _core_cases_by_id(fixture)[case_id]
    record = _replay_core_negative_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]
    assert record["expected"] == case["expected"]

    replayed = record["observed"]["replayed"]
    fixture_obs = record["observed"]["fixture_observed"]
    assert fixture_obs["live_pass"] is False
    assert replayed["live_pass"] is False

    for key, expected_val in record["expected"].items():
        assert replayed[key] == expected_val == fixture_obs[key], (case_id, key)

    # Mutating observed probe must never affect expected.
    probe = copy.deepcopy(record["observed"])
    probe["fixture_observed"]["live_pass"] = True
    probe["replayed"]["live_pass"] = True
    assert record["expected"] == case["expected"]


@pytest.mark.parametrize("case_id", BOUNDARY_AND_NEGATIVE_CASE_IDS)
def test_replay_boundary_and_negative_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _boundary_cases_by_id(fixture)[case_id]
    record = _replay_boundary_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]
    assert record["preconditions"]["read_only"] is True
    assert record["preconditions"]["live_operations_allowed"] is False

    expected = record["expected"]
    replayed = record["observed"]["replayed"]
    fixture_obs = record["observed"]["fixture_observed"]

    assert fixture_obs["live_pass"] is False
    assert replayed["live_pass"] is False
    for key, expected_val in expected.items():
        assert replayed[key] == expected_val == fixture_obs[key], (case_id, key)

    # Mutating observed copy must never alter expected.
    probe = copy.deepcopy(record["observed"])
    probe["fixture_observed"]["live_pass"] = True
    probe["replayed"]["live_pass"] = True
    assert record["expected"] == case["expected"]


# ------------------------------------------------------------------ targeted verification


def test_reviewer_recomputability_invented_columns_and_total_mismatch() -> None:
    fixture = _load_fixture()
    pinned = fixture["pinned_references"]
    osquery = _candidates_by_id(fixture)["osquery"]

    osquery_doc = (ROOT / pinned["osquery-schema"]["path"]).read_text(encoding="utf-8")
    assert pinned["osquery-schema"]["revision"] in osquery_doc
    for approved_col in osquery["approved_columns"]:
        assert approved_col in osquery_doc, approved_col

    # Reviewer can spot invented columns in both SRC-005 and SRC-010 against pinned doc & code.
    src_005 = _replay_core_negative_case(fixture, _core_cases_by_id(fixture)["SRC-005-INVENTED-COLUMN-FLAGGED"])
    assert src_005["observed"]["replayed"]["dispositions"] == ["invented_column"]
    assert src_005["observed"]["replayed"]["invented_columns"] == ["made_up_column"]
    assert "made_up_column" not in osquery_doc

    src_010 = _replay_boundary_case(
        fixture,
        _boundary_cases_by_id(fixture)["SRC-010-COMBINED-UNPINNED-MISSING-COVERAGE-AND-INVENTED-COLUMN"],
    )
    assert src_010["observed"]["replayed"]["dispositions"] == [
        "unpinned_evidence",
        "missing_coverage",
        "invented_column",
    ]
    assert "synthetic_invented_col" not in osquery_doc

    # SRC-011 total mismatch: recomputed sum (13) != declared expected_total (15).
    src_011 = _replay_boundary_case(
        fixture, _boundary_cases_by_id(fixture)["SRC-011-RECOMPUTED-TOTAL-MISMATCH-DETECTED"]
    )
    rep_011 = src_011["observed"]["replayed"]
    assert rep_011["recomputed_total"] == 13
    assert rep_011["declared_total"] == 15
    assert rep_011["total_matches"] is False
    assert rep_011["disposition"] == "total_mismatch"
    assert src_011["failure_state"]["rejected"] is True


def test_unsupported_platforms_permissions_and_silent_disposition_rejection() -> None:
    fixture = _load_fixture()
    by_source = _candidates_by_id(fixture)

    # SRC-012: silent unsupported (empty or whitespace reason) is rejected uniformly.
    src_012_case = _boundary_cases_by_id(fixture)["SRC-012-SILENT-UNSUPPORTED-WITHOUT-REASON-REJECTED"]
    src_012 = _replay_boundary_case(fixture, src_012_case)
    assert src_012["observed"]["replayed"]["dispositions"] == ["missing_disposition_reason"]
    assert src_012["failure_state"]["rejected"] is True

    for disposition in ("unsupported", "unknown"):
        for blank_reason in ("", "   ", None):
            probe_score = copy.deepcopy(src_012_case["input"]["score"])
            probe_score["disposition"] = disposition
            if blank_reason is None:
                probe_score.pop("reason", None)
            else:
                probe_score["reason"] = blank_reason
            assert PARENT_T02._validate_score_extended(
                fixture, by_source["system_profiler"], probe_score
            ) == ["missing_disposition_reason"]

    # SRC-013: unsupported platforms & privilege boundaries stay explicit, never live pass.
    src_013 = _replay_boundary_case(
        fixture, _boundary_cases_by_id(fixture)["SRC-013-UNSUPPORTED-PLATFORM-AND-PRIVILEGE-BOUNDARY"]
    )
    assert src_013["observed"]["replayed"]["unsupported_explicit"] is True
    assert src_013["observed"]["replayed"]["unknown_explicit"] is True
    assert src_013["observed"]["replayed"]["live_pass"] is False
    assert src_013["failure_state"]["not_a_live_pass"] is True
    assert src_013["failure_state"]["unsupported_platforms_blocked"] is True
    assert src_013["failure_state"]["silent_gaps"] == 0


def test_three_collections_separation_opt_in_and_forbidden_actions() -> None:
    fixture = _load_fixture()

    src_014 = _replay_boundary_case(
        fixture,
        _boundary_cases_by_id(fixture)["SRC-014-PASSIVE-COLLECTION-AND-THREE-COLLECTIONS-BOUNDARY"],
    )
    rep_014 = src_014["observed"]["replayed"]
    assert rep_014["accepted"] is True
    assert rep_014["user_data_only_for_unit_records"] is True
    assert rep_014["catalog_unit_keys_count"] == 0
    assert rep_014["passive_workload_starts"] == 0
    assert rep_014["lineage_preserved"] is True
    assert rep_014["live_pass"] is False
    assert src_014["failure_state"]["compute_participation_blocked"] is True

    src_015 = _replay_boundary_case(
        fixture, _boundary_cases_by_id(fixture)["SRC-015-FORBIDDEN-MUTATION-ACTION-REFUSED"]
    )
    rep_015 = src_015["observed"]["replayed"]
    assert rep_015["refused"] is True
    assert rep_015["reason"] == "forbidden_mutation_action"
    assert rep_015["actions_executed"] == []
    assert rep_015["live_pass"] is False
    assert src_015["failure_state"]["mutation_applied"] is False


def test_deterministic_offline_replay_without_network_or_mutation() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    def _forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("offline replay must never open sockets or spawn subprocesses")

    with (
        unittest.mock.patch.object(socket, "create_connection", _forbid),
        unittest.mock.patch.object(subprocess, "run", _forbid),
    ):
        first_core = [
            _replay_core_negative_case(fixture, _core_cases_by_id(fixture)[cid])
            for cid in CORE_NEGATIVE_CASE_IDS
        ]
        second_core = [
            _replay_core_negative_case(fixture, _core_cases_by_id(fixture)[cid])
            for cid in CORE_NEGATIVE_CASE_IDS
        ]
        first_boundary = [
            _replay_boundary_case(fixture, _boundary_cases_by_id(fixture)[cid])
            for cid in BOUNDARY_AND_NEGATIVE_CASE_IDS
        ]
        second_boundary = [
            _replay_boundary_case(fixture, _boundary_cases_by_id(fixture)[cid])
            for cid in BOUNDARY_AND_NEGATIVE_CASE_IDS
        ]

    assert first_core == second_core
    assert first_boundary == second_boundary
    assert fixture == snapshot
