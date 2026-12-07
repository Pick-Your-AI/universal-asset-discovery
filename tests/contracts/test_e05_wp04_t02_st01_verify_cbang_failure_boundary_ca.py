"""Offline negative and boundary contract replay tests for UAD-E05-WP04-T02-ST01 (#449).

Replays every negative and boundary case in `tests/fixtures/planning/e05/cbang.json`
against `docs/planning/e05/test_fah_cbang_assessment.py` without building clients or
performing live operations:
- Verifies synthetic-only, offline metadata (`synthetic_only=True`, `live_pass=False`,
  `not_a_live_pass=True`, `client_build_executed=False`) and PostgreSQL three-collection
  separation (`user_data`, `hardware_catalog`, `software_catalog`)
- Verifies separate recording and agreement of `input_preconditions`, `expected_outcome`,
  `failure_state`, and `observed_outcome` across all negative and boundary cases
- Validates differing CBang versions (`no_reuse`), unresolved dynamic link evidence
  (`no_reuse`), embedded LGPL-2.1-only usage (`no_reuse`), clean-room boundary violations
  (`block_reuse_until_reviewed`), unverified fields kept explicit (`version=None`,
  `abi="unknown"`), and empty-matrix clean-room boundary (`no_obligation`)
- Confirms unsupported platforms/permissions and legacy T01 `fah-cbang.json` failure cases

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

T02_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "cbang.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-cbang.json"
ASSESSMENT_MODULE_PATH = ROOT / "docs" / "planning" / "e05" / "test_fah_cbang_assessment.py"
WORK_ITEM_SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP04-T02-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_MODULE_KEY = "uad_e05_wp04_t02_st01_fah_cbang_assessment"

NEGATIVE_CASE_IDS = (
    "CBANG-T02-003-DIFFERING-LINKED-VERSIONS-NO-REUSE",
    "CBANG-T02-004-UNRESOLVED-DYNAMIC-LINK-EVIDENCE-NO-REUSE",
    "CBANG-T02-006-COMBINED-MATRIX-DIFFERING-UNRESOLVED-AND-EMBEDDED",
    "CBANG-T02-007-BOUNDARY-VIOLATION-LINKED-CBANG-BLOCKS-REUSE",
    "CBANG-T02-008-BOUNDARY-VIOLATION-EMBEDDED-AND-VENDORED-BLOCKS-REUSE",
)

BOUNDARY_CASE_IDS = (
    "CBANG-T02-005-EMBEDDED-USE-REQUIRES-RELINKING-RIGHTS-NO-REUSE",
    "CBANG-T02-009-UNVERIFIED-ABI-AND-NULL-VERSION-UNRESOLVED-LINK",
    "CBANG-T02-010-EMPTY-MATRIX-CLEAN-ROOM-NO-OBLIGATION",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS

EXPECTED_UNSUPPORTED_BOUNDARY_KEYS = frozenset(
    {
        "live_client_build_or_compile",
        "live_bastet_websocket_or_device_telemetry",
        "unprivileged_binary_inspection_or_missing_dt_needed",
        "differing_cbang_component_versions",
        "embedded_or_static_cbang_without_relinking_rights",
        "uad_boundary_linkage_or_vendored_source",
        "compute_participation_without_separate_opt_in",
    }
)


def _load_cbang_assessment_module() -> Any:
    """Load the CBang assessment module using a unique ST01 sys.modules key pre-exec."""
    if ST01_MODULE_KEY in sys.modules:
        return sys.modules[ST01_MODULE_KEY]
    spec = importlib.util.spec_from_file_location(ST01_MODULE_KEY, ASSESSMENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None, f"cannot load {ASSESSMENT_MODULE_PATH}"
    mod = importlib.util.module_from_spec(spec)
    # Register in sys.modules before exec_module so dataclasses/type resolution stay isolated.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cbang_mod = _load_cbang_assessment_module()


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _replay_case_and_assert_separate_outcomes(case: dict[str, Any]) -> Any:
    """Replay one T02 case and verify separate expected, failure_state, and observed fields."""
    cid = case["case_id"]
    input_pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert input_pre is not expected
    assert expected is not observed
    assert failure_state is not observed

    assert input_pre["synthetic_only"] is True, cid
    assert input_pre["live_operations"] is False, cid
    assert input_pre["client_build_executed"] is False, cid

    assert failure_state["not_a_live_pass"] is True, cid
    assert failure_state["client_build_triggered"] is False, cid
    assert failure_state["evidence_assessment_blocked"] is False, cid

    assert observed["offline_verification"] is True, cid
    assert observed["live_pass"] is False, cid
    assert observed["client_build_executed"] is False, cid

    assessment_input = copy.deepcopy(input_pre["assessment_input"])
    snapshot_before = copy.deepcopy(assessment_input)
    result = cbang_mod.assess(assessment_input)
    assert assessment_input == snapshot_before, f"{cid}: assess mutated input"

    assert set(result.op_log) <= cbang_mod.NO_BUILD_OPS, cid
    assert not any("build" in op or "compile" in op or "link_" in op for op in result.op_log), cid

    # Compare replayed outcome against expected_outcome.
    assert result.recommendation == expected["recommendation"], cid
    assert list(result.reasons) == expected["reasons"], cid
    assert list(result.op_log) == expected["op_log"], cid

    # Compare replayed outcome independently against observed_outcome.
    assert result.recommendation == observed["recommendation"], cid
    assert list(result.reasons) == observed["reasons"], cid
    assert list(result.op_log) == observed["op_log"], cid

    matrix = assessment_input["matrix"]
    assert len(matrix) == expected["matrix_row_count"], cid
    assert len(matrix) == observed["matrix_row_count"], cid
    assert expected["evidence_rows_preserved"] is True, cid

    linked_rows = [row for row in matrix if row["usage"] in ("linked", "embedded")]
    assert len(linked_rows) == expected["linked_or_embedded_count"], cid
    assert sorted({row["version"] for row in linked_rows if row.get("version")}) == (
        expected["distinct_linked_versions"]
    ), cid
    assert [row["component_id"] for row in linked_rows if row.get("link_evidence") == "unresolved"] == (
        expected["unresolved_component_ids"]
    ), cid
    assert [row["component_id"] for row in matrix if row["usage"] == "embedded"] == (
        expected["embedded_component_ids"]
    ), cid
    assert [row["component_id"] for row in matrix if row["usage"] == "api_only"] == (
        expected["api_only_component_ids"]
    ), cid

    return result


# ------------------------------------------------------------------ isolation & hygiene


def test_st01_module_uses_unique_sys_modules_key_and_repo_layout_is_clean() -> None:
    assert ST01_MODULE_KEY.startswith("uad_e05_wp04_t02_st01_")
    assert ST01_MODULE_KEY in sys.modules
    assert sys.modules[ST01_MODULE_KEY] is cbang_mod
    assert Path(cbang_mod.__file__).resolve() == ASSESSMENT_MODULE_PATH.resolve()

    assert T02_FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert ASSESSMENT_MODULE_PATH.is_file()
    assert WORK_ITEM_SPEC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_fixture_subtask_metadata_and_synthetic_offline_preconditions() -> None:
    fixture = _load_json(T02_FIXTURE_PATH)
    assert fixture["work_item"] == "UAD-E05-WP04-T02"
    assert fixture["issue"] == 413
    assert fixture["subtask"] == {"id": "UAD-E05-WP04-T02-ST01", "issue": 449}
    assert fixture["source"] == "foldingathome"
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["client_build_executed"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["client_build_allowed"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert set(pre["allowed_no_build_ops"]) == cbang_mod.NO_BUILD_OPS

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["dependency_evidence_schema"] == "software_catalog"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc


def test_unsupported_platforms_and_permissions_explicitly_mark_non_live_pass() -> None:
    fixture = _load_json(T02_FIXTURE_PATH)
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert EXPECTED_UNSUPPORTED_BOUNDARY_KEYS <= set(unsupported.keys())
    for key in EXPECTED_UNSUPPORTED_BOUNDARY_KEYS:
        value = unsupported[key]
        assert isinstance(value, str) and value, key
    assert "not_a_live_pass" in unsupported["live_client_build_or_compile"]
    assert "not_a_live_pass" in unsupported["live_bastet_websocket_or_device_telemetry"]
    assert "not_a_live_pass" in unsupported["unprivileged_binary_inspection_or_missing_dt_needed"]
    assert unsupported["differing_cbang_component_versions"].startswith("no_reuse")
    assert unsupported["embedded_or_static_cbang_without_relinking_rights"].startswith("no_reuse")
    assert unsupported["uad_boundary_linkage_or_vendored_source"] == "block_reuse_until_reviewed"
    assert "separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]


# ------------------------------------------------------------------ negative & boundary replay


def test_fixture_negative_and_boundary_case_inventory_is_complete() -> None:
    fixture = _load_json(T02_FIXTURE_PATH)
    negative_in_fixture = tuple(
        c["case_id"] for c in fixture["cases"] if c["classification"] == "negative"
    )
    boundary_in_fixture = tuple(
        c["case_id"] for c in fixture["cases"] if c["classification"] == "boundary"
    )
    assert negative_in_fixture == NEGATIVE_CASE_IDS
    assert boundary_in_fixture == BOUNDARY_CASE_IDS


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_negative_and_boundary_case_replay_matches_expected_and_observed(case_id: str) -> None:
    fixture = _load_json(T02_FIXTURE_PATH)
    case = _case_by_id(fixture, case_id)
    assert case["classification"] in ("negative", "boundary")

    first = _replay_case_and_assert_separate_outcomes(case)
    second = _replay_case_and_assert_separate_outcomes(case)
    assert first == second


@pytest.mark.parametrize("case_id", NEGATIVE_CASE_IDS)
def test_every_negative_case_blocks_reuse_without_blocking_evidence_assessment(case_id: str) -> None:
    fixture = _load_json(T02_FIXTURE_PATH)
    case = _case_by_id(fixture, case_id)
    result = _replay_case_and_assert_separate_outcomes(case)

    assert result.recommendation in ("no_reuse", "block_reuse_until_reviewed")
    assert result.reasons, case_id
    assert case["failure_state"]["blocked"] is True
    assert case["failure_state"]["reuse_blocked"] is True
    assert case["failure_state"]["not_a_live_pass"] is True
    assert case["failure_state"]["evidence_assessment_blocked"] is False


def test_differing_cbang_versions_without_building_clients() -> None:
    fixture = _load_json(T02_FIXTURE_PATH)
    for cid in (
        "CBANG-T02-003-DIFFERING-LINKED-VERSIONS-NO-REUSE",
        "CBANG-T02-006-COMBINED-MATRIX-DIFFERING-UNRESOLVED-AND-EMBEDDED",
    ):
        case = _case_by_id(fixture, cid)
        result = _replay_case_and_assert_separate_outcomes(case)
        assert result.recommendation == "no_reuse"
        assert "differing_cbang_versions" in result.reasons
        assert len(case["expected_outcome"]["distinct_linked_versions"]) > 1
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["client_build_executed"] is False


def test_unresolved_dynamic_link_and_unverified_abi_fail_closed() -> None:
    fixture = _load_json(T02_FIXTURE_PATH)
    for cid in (
        "CBANG-T02-004-UNRESOLVED-DYNAMIC-LINK-EVIDENCE-NO-REUSE",
        "CBANG-T02-006-COMBINED-MATRIX-DIFFERING-UNRESOLVED-AND-EMBEDDED",
        "CBANG-T02-009-UNVERIFIED-ABI-AND-NULL-VERSION-UNRESOLVED-LINK",
    ):
        case = _case_by_id(fixture, cid)
        result = _replay_case_and_assert_separate_outcomes(case)
        assert result.recommendation == "no_reuse"
        assert "unresolved_dynamic_link_evidence" in result.reasons
        assert case["expected_outcome"]["unresolved_component_ids"]

    unverified_case = _case_by_id(
        fixture, "CBANG-T02-009-UNVERIFIED-ABI-AND-NULL-VERSION-UNRESOLVED-LINK"
    )
    rows = {
        row["component_id"]: row
        for row in unverified_case["input_preconditions"]["assessment_input"]["matrix"]
    }
    unverified_row = rows["cbang-synthetic-unverified"]
    assert unverified_row["version"] is None
    assert unverified_row["abi"] == "unknown"
    assert unverified_row["link_evidence"] == "unresolved"
    assert unverified_case["failure_state"]["blocked"] is True
    assert unverified_case["failure_state"]["reuse_blocked"] is True


def test_embedded_usage_and_empty_matrix_boundaries() -> None:
    fixture = _load_json(T02_FIXTURE_PATH)

    embedded_case = _case_by_id(
        fixture, "CBANG-T02-005-EMBEDDED-USE-REQUIRES-RELINKING-RIGHTS-NO-REUSE"
    )
    embedded_result = _replay_case_and_assert_separate_outcomes(embedded_case)
    assert embedded_result.recommendation == "no_reuse"
    assert embedded_result.reasons == ("embedded_use_requires_relinking_rights",)
    assert embedded_case["failure_state"]["blocked"] is True
    assert embedded_case["failure_state"]["reuse_blocked"] is True

    empty_case = _case_by_id(fixture, "CBANG-T02-010-EMPTY-MATRIX-CLEAN-ROOM-NO-OBLIGATION")
    empty_result = _replay_case_and_assert_separate_outcomes(empty_case)
    assert empty_result.recommendation == "no_obligation"
    assert empty_result.reasons == ()
    assert empty_case["failure_state"]["blocked"] is False
    assert empty_case["failure_state"]["reuse_blocked"] is False
    assert empty_case["failure_state"]["not_a_live_pass"] is True


def test_uad_boundary_violation_cases_override_matrix_state() -> None:
    fixture = _load_json(T02_FIXTURE_PATH)

    linked_violation = _case_by_id(
        fixture, "CBANG-T02-007-BOUNDARY-VIOLATION-LINKED-CBANG-BLOCKS-REUSE"
    )
    linked_res = _replay_case_and_assert_separate_outcomes(linked_violation)
    assert linked_res.recommendation == "block_reuse_until_reviewed"
    assert linked_res.reasons == ("boundary_violation",)

    embedded_vendored_violation = _case_by_id(
        fixture, "CBANG-T02-008-BOUNDARY-VIOLATION-EMBEDDED-AND-VENDORED-BLOCKS-REUSE"
    )
    ev_res = _replay_case_and_assert_separate_outcomes(embedded_vendored_violation)
    assert ev_res.recommendation == "block_reuse_until_reviewed"
    assert ev_res.reasons == ("boundary_violation",)


def test_legacy_t01_failure_cases_remain_consistent_with_contract() -> None:
    t01 = _load_json(T01_FIXTURE_PATH)
    assert t01["synthetic_only"] is True
    assert t01["contains_real_pii_or_serials"] is False

    result = cbang_mod.assess(t01)
    assert result.recommendation == "no_reuse"
    assert set(result.reasons) == {
        "differing_cbang_versions",
        "embedded_use_requires_relinking_rights",
        "unresolved_dynamic_link_evidence",
    }
    assert set(result.op_log) <= cbang_mod.NO_BUILD_OPS

    failure_cases = {fc["case_id"]: fc for fc in t01["failure_cases"]}
    assert set(failure_cases) == {
        "cbang_differing_versions_no_reuse",
        "cbang_unresolved_link_evidence_no_reuse",
        "cbang_clean_room_api_only_ok",
        "cbang_boundary_violation_blocks_reuse",
    }
    assert failure_cases["cbang_differing_versions_no_reuse"]["expected_recommendation"] == "no_reuse"
    assert (
        failure_cases["cbang_unresolved_link_evidence_no_reuse"]["expected_recommendation"]
        == "no_reuse"
    )
    assert failure_cases["cbang_clean_room_api_only_ok"]["expected_recommendation"] == "no_obligation"
    assert (
        failure_cases["cbang_boundary_violation_blocks_reuse"]["expected_recommendation"]
        == "block_reuse_until_reviewed"
    )


# ------------------------------------------------------------------ causal mutation controls


def test_mutation_controls_isolate_every_negative_and_boundary_trigger() -> None:
    fixture = _load_json(T02_FIXTURE_PATH)

    # 1. Re-pinning differing versions clears differing_cbang_versions.
    c003 = copy.deepcopy(
        _case_by_id(fixture, "CBANG-T02-003-DIFFERING-LINKED-VERSIONS-NO-REUSE")[
            "input_preconditions"
        ]["assessment_input"]
    )
    for row in c003["matrix"]:
        row["version"] = "1.8.0"
    r003 = cbang_mod.assess(c003)
    assert r003.recommendation == "reuse_with_relinking_obligations"
    assert r003.reasons == ()

    # 2. Resolving link_evidence clears unresolved_dynamic_link_evidence (both T02-004 and T02-009).
    for cid in (
        "CBANG-T02-004-UNRESOLVED-DYNAMIC-LINK-EVIDENCE-NO-REUSE",
        "CBANG-T02-009-UNVERIFIED-ABI-AND-NULL-VERSION-UNRESOLVED-LINK",
    ):
        data = copy.deepcopy(
            _case_by_id(fixture, cid)["input_preconditions"]["assessment_input"]
        )
        for row in data["matrix"]:
            row["link_evidence"] = "resolved"
        res = cbang_mod.assess(data)
        assert "unresolved_dynamic_link_evidence" not in res.reasons
        assert res.recommendation == "reuse_with_relinking_obligations"

    # 3. Switching embedded -> linked clears embedded_use_requires_relinking_rights.
    c005 = copy.deepcopy(
        _case_by_id(fixture, "CBANG-T02-005-EMBEDDED-USE-REQUIRES-RELINKING-RIGHTS-NO-REUSE")[
            "input_preconditions"
        ]["assessment_input"]
    )
    for row in c005["matrix"]:
        if row["usage"] == "embedded":
            row["usage"] = "linked"
    r005 = cbang_mod.assess(c005)
    assert r005.recommendation == "reuse_with_relinking_obligations"
    assert r005.reasons == ()

    # 4. Clearing boundary flags restores matrix-derived recommendation.
    c007 = copy.deepcopy(
        _case_by_id(fixture, "CBANG-T02-007-BOUNDARY-VIOLATION-LINKED-CBANG-BLOCKS-REUSE")[
            "input_preconditions"
        ]["assessment_input"]
    )
    c007["uad_boundary"]["linked_cbang"] = False
    r007 = cbang_mod.assess(c007)
    assert r007.recommendation == "no_obligation"
    assert r007.reasons == ()

    c008 = copy.deepcopy(
        _case_by_id(
            fixture, "CBANG-T02-008-BOUNDARY-VIOLATION-EMBEDDED-AND-VENDORED-BLOCKS-REUSE"
        )["input_preconditions"]["assessment_input"]
    )
    c008["uad_boundary"]["embedded_cbang"] = False
    c008["uad_boundary"]["vendored_source"] = False
    r008 = cbang_mod.assess(c008)
    assert r008.recommendation == "reuse_with_relinking_obligations"
    assert r008.reasons == ()

    # 5. Injecting boundary violation into empty matrix transitions no_obligation -> block_reuse_until_reviewed.
    c010 = copy.deepcopy(
        _case_by_id(fixture, "CBANG-T02-010-EMPTY-MATRIX-CLEAN-ROOM-NO-OBLIGATION")[
            "input_preconditions"
        ]["assessment_input"]
    )
    c010["uad_boundary"]["linked_cbang"] = True
    r010 = cbang_mod.assess(c010)
    assert r010.recommendation == "block_reuse_until_reviewed"
    assert r010.reasons == ("boundary_violation",)
    assert set(r010.op_log) <= cbang_mod.NO_BUILD_OPS
