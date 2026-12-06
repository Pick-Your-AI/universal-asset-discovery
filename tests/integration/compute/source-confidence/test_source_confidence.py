"""Synthetic integration tests for source confidence scoring and conflict preservation.

Table-driven against tests/fixtures/uad/initial-inventory/source-confidence.json:
every case carries its expected disposition, tier, resolved state/value, source
counts and required rationale codes.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))

from source_confidence import (  # noqa: E402
    REQUIRED_PROVENANCE_FIELDS,
    WorkloadExecutionGuard,
    compute_fixture_digest,
    evaluate_case,
    run_fixture_replay,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "source-confidence.json"
FIXTURE_DATA = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE_DATA["cases"]
CASES_BY_ID = {case["case_id"]: case for case in CASES}


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_source_confidence_fixture_case(case: dict) -> None:
    guard = WorkloadExecutionGuard()
    result = evaluate_case(case, guard=guard)
    expected = case["expected"]

    assert result["case_id"] == case["case_id"]
    assert result["disposition"] == expected["disposition"]
    assert result["confidence_tier"] == expected["confidence_tier"]
    assert result["resolved_state"] == expected["resolved_state"]
    assert result["resolved_value"] == expected["resolved_value"]
    assert result["independent_source_count"] == expected["independent_source_count"]
    assert result["correlated_duplicates_ignored"] == expected["correlated_duplicates_ignored"]
    assert result["preserved_observation_count"] == expected["preserved_observation_count"]
    assert result["rejection_reason"] == expected["rejection_reason"]
    assert result["workload_invocations"] == 0

    for code in expected["required_rationale_codes"]:
        assert code in result["rationale_codes"], (
            f"missing rationale code {code!r} in {result['rationale_codes']}"
        )

    if expected["disposition"] == "admitted":
        assert len(result["preserved_observations"]) == len(case["observations"])
        for obs in result["preserved_observations"]:
            assert set(REQUIRED_PROVENANCE_FIELDS) <= obs.keys()
            assert obs["observed_at"] and obs["ingested_at"]
            assert obs["device_id"] and obs["source_record_id"]
            assert obs["collector_version"]
            assert obs["schema_version"] == "1.0.0"


def test_admitted_fixture_observations_conform_to_v1_envelope_schema() -> None:
    schema = json.loads((ROOT / "schemas" / "observations" / "v1.json").read_text(encoding="utf-8"))
    required = set(schema["required"])
    for case in CASES:
        if case["expected"]["disposition"] != "admitted":
            continue
        for obs in case["observations"]:
            assert required <= obs.keys()
            assert obs["catalog_id"] is None and obs["match_confidence"] is None


def test_same_age_conflict_preserves_both_competing_sources() -> None:
    case = CASES_BY_ID["SC-01-SAME-AGE-CONFLICT"]
    result = evaluate_case(case)
    assert result["resolved_state"] == "conflicting"
    assert result["resolved_value"] is None
    assert result["confidence_tier"] == "low"
    assert len(result["conflicting_values"]) == 2
    assert {entry["value"] for entry in result["conflicting_values"]} == {8192, 6144}
    assert len(result["preserved_observations"]) == 2
    assert "same_age_conflict" in result["rationale_codes"]


def test_copied_derived_source_does_not_inflate_confidence() -> None:
    case = CASES_BY_ID["SC-02-COPIED-SOURCE"]
    single_source_case = {**case, "observations": [case["observations"][0]]}

    single_result = evaluate_case(single_source_case)
    copied_result = evaluate_case(case)
    assert copied_result["confidence_score"] == single_result["confidence_score"]
    assert copied_result["confidence_tier"] == single_result["confidence_tier"] == "medium"
    assert copied_result["independent_source_count"] == 1
    assert copied_result["correlated_duplicates_ignored"] == 1
    assert copied_result["preserved_observation_count"] == 2
    assert "correlated_duplicate_ignored" in copied_result["rationale_codes"]


def test_stale_exact_identifier_is_downgraded_to_low() -> None:
    case = CASES_BY_ID["SC-04-STALE-EXACT-IDENTIFIER"]
    result = evaluate_case(case)
    assert result["resolved_state"] == "observed"
    assert result["resolved_value"] == "0x0000:0x0001"
    assert result["confidence_tier"] == "low"
    assert result["confidence_score"] == 0.8
    assert "stale_observation" in result["rationale_codes"]
    assert "specificity:exact_identifier" in result["rationale_codes"]


def test_permission_denied_and_unavailable_are_never_coerced_to_false() -> None:
    for case_id in ("SC-05-PERMISSION-DENIED", "SC-06-UNAVAILABLE-NOT-FALSE"):
        case = CASES_BY_ID[case_id]
        result = evaluate_case(case)
        assert result["resolved_state"] == "unknown"
        assert result["resolved_value"] is None
        assert result["resolved_value"] is not False
        assert result["confidence_tier"] == "none"
        assert result["confidence_score"] == 0.0
        assert "unavailable_kept_explicit_unknown" in result["rationale_codes"]


def test_missing_provenance_is_refused_at_admission() -> None:
    case = CASES_BY_ID["SC-07-MISSING-PROVENANCE-REFUSED"]
    result = evaluate_case(case)
    assert result["disposition"] == "refused"
    assert result["rejection_reason"] == "missing_provenance"
    assert result["resolved_state"] == "refused"
    assert result["preserved_observation_count"] == 0
    assert "missing_provenance" in result["rationale_codes"]


def test_workload_violation_is_refused_without_execution() -> None:
    case = CASES_BY_ID["SC-08-WORKLOAD-VIOLATION-REFUSED"]
    guard = WorkloadExecutionGuard()
    result = evaluate_case(case, guard=guard)
    assert result["disposition"] == "refused"
    assert result["rejection_reason"] == "passive_phase1_violation"
    assert result["resolved_state"] == "refused"
    assert result["preserved_observation_count"] == 0
    assert result["workload_invocations"] == 0
    assert guard.invocations == 0
    assert "passive_phase1_violation" in result["rationale_codes"]


def test_replay_harness_emits_case_ids_and_stable_digest() -> None:
    replay = run_fixture_replay(FIXTURE_PATH)
    assert replay["case_count"] == len(CASES)
    assert replay["fixture_sha256"] == compute_fixture_digest(FIXTURE_PATH)
    assert len(replay["fixture_sha256"]) == 64
    assert [result["case_id"] for result in replay["results"]] == [
        case["case_id"] for case in CASES
    ]
    assert all(result["workload_invocations"] == 0 for result in replay["results"])
