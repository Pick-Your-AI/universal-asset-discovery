"""Offline contract tests for UAD-E06-WP10-T01-ST01 (#535).

Replays the synthetic Phase 1 passive fixture at
``tests/fixtures/uad/initial-inventory/source-confidence.json`` against
``tests/integration/compute/source-confidence/source_confidence.py`` and
validates every planned positive, negative/refusal, and boundary case:
- All 8 documented ST01 cases (``SC-01-SAME-AGE-CONFLICT`` through
  ``SC-08-WORKLOAD-VIOLATION-REFUSED``) match expected disposition, tier,
  resolved state/value, source counts, rationale codes, and refusal reasons
- Admitted observations conform to ``schemas/observations/v1.json`` and
  keep unit-specific evidence in ``user_data`` with full provenance
- Same-age and cross-age conflicts preserve both competing observations
- Correlated/copied sources never inflate confidence above single-source
- Stale exact identifiers downgrade to ``low``; fresh exact identifiers reach
  ``high``; aging observations drop to ``medium``
- ``permission_denied`` and ``unavailable`` stay explicitly ``unknown``/``None``
  (never coerced to ``False`` or ``0``) with ``confidence_tier == "none"``
- Missing provenance, ambiguous device context, and passive Phase 1 workload
  execution claims are refused with zero workload invocations

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import copy
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "source-confidence.json"
MODULE_PATH = ROOT / "tests" / "integration" / "compute" / "source-confidence" / "source_confidence.py"
DOC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "source-confidence.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E06-WP10-T01-ST01.md"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e06_wp10_t01_source_confidence", MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_SC_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _SC_MOD
_MOD_SPEC.loader.exec_module(_SC_MOD)

CONFLICT_SCORE_CAP: float = _SC_MOD.CONFLICT_SCORE_CAP
REQUIRED_PROVENANCE_FIELDS: tuple[str, ...] = _SC_MOD.REQUIRED_PROVENANCE_FIELDS
WorkloadExecutionGuard = _SC_MOD.WorkloadExecutionGuard
compute_fixture_digest = _SC_MOD.compute_fixture_digest
evaluate_case = _SC_MOD.evaluate_case
run_fixture_replay = _SC_MOD.run_fixture_replay

EXPECTED_CASE_IDS = (
    "SC-01-SAME-AGE-CONFLICT",
    "SC-02-COPIED-SOURCE",
    "SC-03-INDEPENDENT-CORROBORATION",
    "SC-04-STALE-EXACT-IDENTIFIER",
    "SC-05-PERMISSION-DENIED",
    "SC-06-UNAVAILABLE-NOT-FALSE",
    "SC-07-MISSING-PROVENANCE-REFUSED",
    "SC-08-WORKLOAD-VIOLATION-REFUSED",
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
)

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    assert FIXTURE_DATA["schema_version"] == "1.0.0"
    assert isinstance(FIXTURE_DATA["description"], str) and FIXTURE_DATA["description"].strip()
    assert isinstance(CASES, list) and len(CASES) == len(EXPECTED_CASE_IDS)

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in source-confidence.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    doc_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "source-confidence.json" in doc_text
    spec_doc_text = DOC_PATH.read_text(encoding="utf-8")
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in spec_doc_text, f"{case_id} missing from {DOC_PATH}"


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    guard = WorkloadExecutionGuard()
    result = evaluate_case(case, guard=guard)
    expected = case["expected"]

    assert result["case_id"] == case["case_id"]
    assert result["field_name"] == case["field_name"]
    assert result["disposition"] == expected["disposition"]
    assert result["confidence_tier"] == expected["confidence_tier"]
    assert result["resolved_state"] == expected["resolved_state"]
    assert result["resolved_value"] == expected["resolved_value"]
    assert result["independent_source_count"] == expected["independent_source_count"]
    assert result["correlated_duplicates_ignored"] == expected["correlated_duplicates_ignored"]
    assert result["preserved_observation_count"] == expected["preserved_observation_count"]
    assert result["rejection_reason"] == expected["rejection_reason"]
    assert result["workload_invocations"] == 0
    assert guard.invocations == 0

    for code in expected["required_rationale_codes"]:
        assert code in result["rationale_codes"], (
            f"missing rationale code {code!r} in {result['rationale_codes']}"
        )

    if expected["disposition"] == "admitted":
        assert result["device_id"] == case["observations"][0]["device_id"]
        assert len(result["preserved_observations"]) == len(case["observations"])
        assert len(result["per_observation_evidence"]) == len(case["observations"])
        for obs in result["preserved_observations"]:
            assert set(REQUIRED_PROVENANCE_FIELDS) <= set(obs.keys())
            assert obs["observed_at"] and obs["ingested_at"]
            assert obs["device_id"] and obs["source_record_id"]
            assert obs["collector_version"]
            assert obs["schema_version"] == "1.0.0"
    else:
        assert result["device_id"] is None
        assert result["confidence_score"] == 0.0
        assert result["preserved_observations"] == []
        assert result["conflicting_values"] == []
        assert result["per_observation_evidence"] == []


def test_admitted_observations_conform_to_v1_envelope_schema() -> None:
    schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required = set(schema["required"])
    allowed = set(schema["properties"].keys())
    quality_allowed = set(schema["properties"]["quality"]["properties"].keys())
    quality_states = set(schema["properties"]["quality"]["properties"]["state"]["enum"])

    for case in CASES:
        if case["expected"]["disposition"] != "admitted":
            continue
        for obs in case["observations"]:
            obs_keys = set(obs.keys())
            assert required <= obs_keys
            assert obs_keys <= allowed
            for uuid_field in ("source_id", "device_id", "observation_id"):
                assert UUID_RE.fullmatch(obs[uuid_field]), f"invalid UUID {uuid_field}: {obs[uuid_field]}"
            assert 1 <= len(obs["source_record_id"]) <= 256
            assert len(obs["collector_version"]) >= 1
            assert obs["schema_version"] == "1.0.0"
            for ts_field in ("observed_at", "ingested_at"):
                parsed = datetime.fromisoformat(obs[ts_field].replace("Z", "+00:00"))
                assert parsed.tzinfo is not None
            assert obs["catalog_id"] is None
            assert obs["match_confidence"] is None
            if "quality" in obs:
                quality = obs["quality"]
                assert set(quality.keys()) <= quality_allowed
                assert quality["state"] in quality_states
                assert isinstance(quality["reasons"], list)
                assert all(isinstance(r, str) and len(r) >= 1 for r in quality["reasons"])


def test_replay_harness_determinism_and_digest() -> None:
    first = run_fixture_replay(FIXTURE_PATH)
    second = run_fixture_replay(FIXTURE_PATH)
    digest = compute_fixture_digest(FIXTURE_PATH)

    assert first == second
    assert first["fixture_sha256"] == digest
    assert len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest)
    assert first["case_count"] == len(CASES)
    assert [r["case_id"] for r in first["results"]] == list(EXPECTED_CASE_IDS)
    assert all(r["workload_invocations"] == 0 for r in first["results"])


def test_same_age_conflict_preserves_evidence_and_caps_score() -> None:
    case = CASES_BY_ID["SC-01-SAME-AGE-CONFLICT"]
    result = evaluate_case(case)

    assert result["disposition"] == "admitted"
    assert result["resolved_state"] == "conflicting"
    assert result["resolved_value"] is None
    assert result["confidence_tier"] == "low"
    assert result["confidence_score"] == CONFLICT_SCORE_CAP == 0.45
    assert result["independent_source_count"] == 2
    assert result["preserved_observation_count"] == 2
    assert len(result["conflicting_values"]) == 2
    assert {item["value"] for item in result["conflicting_values"]} == {8192, 6144}
    assert "same_age_conflict" in result["rationale_codes"]
    assert "preserved_conflicting_evidence" in result["rationale_codes"]


def test_cross_age_conflict_emits_source_conflict() -> None:
    case = copy.deepcopy(CASES_BY_ID["SC-01-SAME-AGE-CONFLICT"])
    case["case_id"] = "SC-SYNTHETIC-EDGE-CROSS-AGE-CONFLICT"
    case["observations"][1]["observed_at"] = "2026-01-01T23:00:00Z"

    result = evaluate_case(case)
    assert result["disposition"] == "admitted"
    assert result["resolved_state"] == "conflicting"
    assert result["resolved_value"] is None
    assert result["confidence_tier"] == "low"
    assert "source_conflict" in result["rationale_codes"]
    assert "preserved_conflicting_evidence" in result["rationale_codes"]


def test_copied_source_and_shared_lineage_anti_inflation() -> None:
    case = CASES_BY_ID["SC-02-COPIED-SOURCE"]
    single_baseline = {**case, "observations": [case["observations"][0]]}

    single_result = evaluate_case(single_baseline)
    copied_result = evaluate_case(case)

    assert copied_result["confidence_score"] == single_result["confidence_score"] == 0.9
    assert copied_result["confidence_tier"] == single_result["confidence_tier"] == "medium"
    assert copied_result["independent_source_count"] == 1
    assert copied_result["correlated_duplicates_ignored"] == 1
    assert copied_result["preserved_observation_count"] == 2
    assert "correlated_duplicate_ignored" in copied_result["rationale_codes"]

    same_lineage_no_derived = copy.deepcopy(case)
    same_lineage_no_derived["case_id"] = "SC-SYNTHETIC-EDGE-SHARED-LINEAGE"
    same_lineage_no_derived["observations"][1]["normalized_value"]["derived_from_record_id"] = None
    lineage_result = evaluate_case(same_lineage_no_derived)

    assert lineage_result["confidence_score"] == single_result["confidence_score"]
    assert lineage_result["confidence_tier"] == "medium"
    assert lineage_result["independent_source_count"] == 1
    assert lineage_result["correlated_duplicates_ignored"] == 1


def test_independent_corroboration_elevates_to_high_tier() -> None:
    case = CASES_BY_ID["SC-03-INDEPENDENT-CORROBORATION"]
    single_baseline = {**case, "observations": [case["observations"][0]]}

    single_result = evaluate_case(single_baseline)
    corroborated_result = evaluate_case(case)

    assert single_result["confidence_tier"] == "medium"
    assert single_result["confidence_score"] == 0.9
    assert corroborated_result["confidence_tier"] == "high"
    assert corroborated_result["confidence_score"] == 1.0
    assert corroborated_result["independent_source_count"] == 2
    assert corroborated_result["correlated_duplicates_ignored"] == 0
    assert "independent_corroboration" in corroborated_result["rationale_codes"]


def test_stale_exact_identifier_downgrade_and_freshness_boundaries() -> None:
    stale_case = CASES_BY_ID["SC-04-STALE-EXACT-IDENTIFIER"]
    stale_result = evaluate_case(stale_case)

    assert stale_result["resolved_state"] == "observed"
    assert stale_result["resolved_value"] == "0x0000:0x0001"
    assert stale_result["confidence_tier"] == "low"
    assert stale_result["confidence_score"] == 0.8
    assert "stale_observation" in stale_result["rationale_codes"]
    assert "specificity:exact_identifier" in stale_result["rationale_codes"]

    fresh_exact_case = copy.deepcopy(stale_case)
    fresh_exact_case["case_id"] = "SC-SYNTHETIC-EDGE-FRESH-EXACT-ID"
    fresh_exact_case["observations"][0]["observed_at"] = "2026-01-14T20:00:00Z"
    fresh_result = evaluate_case(fresh_exact_case)
    assert fresh_result["confidence_tier"] == "high"
    assert fresh_result["confidence_score"] == 1.0
    assert "fresh_observation" in fresh_result["rationale_codes"]

    aging_exact_case = copy.deepcopy(stale_case)
    aging_exact_case["case_id"] = "SC-SYNTHETIC-EDGE-AGING-EXACT-ID"
    aging_exact_case["observations"][0]["observed_at"] = "2026-01-13T00:00:00Z"
    aging_result = evaluate_case(aging_exact_case)
    assert aging_result["confidence_tier"] == "medium"
    assert aging_result["confidence_score"] == 0.85
    assert "aging_observation" in aging_result["rationale_codes"]


def test_permission_denied_and_unavailable_never_coerced_to_false() -> None:
    for case_id in ("SC-05-PERMISSION-DENIED", "SC-06-UNAVAILABLE-NOT-FALSE"):
        result = evaluate_case(CASES_BY_ID[case_id])
        assert result["disposition"] == "admitted"
        assert result["resolved_state"] == "unknown"
        assert result["resolved_value"] is None
        assert result["resolved_value"] is not False
        assert result["resolved_value"] != 0
        assert result["confidence_tier"] == "none"
        assert result["confidence_score"] == 0.0
        assert "unavailable_kept_explicit_unknown" in result["rationale_codes"]

    # When one independent witness is denied/unknown and another provides a real
    # observation, the unknown witness does not erase the observed value or add corroboration.
    mixed_case = copy.deepcopy(CASES_BY_ID["SC-05-PERMISSION-DENIED"])
    mixed_case["case_id"] = "SC-SYNTHETIC-EDGE-MIXED-UNKNOWN-AND-OBSERVED"
    observed_witness = copy.deepcopy(CASES_BY_ID["SC-03-INDEPENDENT-CORROBORATION"]["observations"][0])
    observed_witness["source_record_id"] = "sc-synthetic-mixed-observed"
    observed_witness["normalized_value"]["field_name"] = "cuda_capable"
    observed_witness["normalized_value"]["value"] = True
    mixed_case["observations"].append(observed_witness)

    mixed_result = evaluate_case(mixed_case)
    assert mixed_result["disposition"] == "admitted"
    assert mixed_result["resolved_state"] == "observed"
    assert mixed_result["resolved_value"] is True
    assert mixed_result["confidence_tier"] == "medium"
    assert mixed_result["independent_source_count"] == 2
    assert "independent_corroboration" not in mixed_result["rationale_codes"]


def test_refusal_cases_and_edge_refusals() -> None:
    # SC-07: missing provenance
    missing_prov_result = evaluate_case(CASES_BY_ID["SC-07-MISSING-PROVENANCE-REFUSED"])
    assert missing_prov_result["disposition"] == "refused"
    assert missing_prov_result["rejection_reason"] == "missing_provenance"
    assert missing_prov_result["resolved_state"] == "refused"
    assert missing_prov_result["preserved_observation_count"] == 0

    # SC-08: passive Phase 1 workload violation
    guard = WorkloadExecutionGuard()
    workload_result = evaluate_case(CASES_BY_ID["SC-08-WORKLOAD-VIOLATION-REFUSED"], guard=guard)
    assert workload_result["disposition"] == "refused"
    assert workload_result["rejection_reason"] == "passive_phase1_violation"
    assert workload_result["resolved_state"] == "refused"
    assert workload_result["workload_invocations"] == 0
    assert guard.invocations == 0

    # Edge: passive_only=False alone is also refused
    passive_false_case = copy.deepcopy(CASES_BY_ID["SC-08-WORKLOAD-VIOLATION-REFUSED"])
    passive_false_case["case_id"] = "SC-SYNTHETIC-EDGE-PASSIVE-FALSE"
    passive_false_case["observations"][0]["raw_value"]["workload_started"] = False
    passive_false_result = evaluate_case(passive_false_case, guard=guard)
    assert passive_false_result["disposition"] == "refused"
    assert passive_false_result["rejection_reason"] == "passive_phase1_violation"
    assert guard.invocations == 0

    # Edge: unsupported schema_version is refused as missing_provenance
    bad_schema_case = copy.deepcopy(CASES_BY_ID["SC-03-INDEPENDENT-CORROBORATION"])
    bad_schema_case["case_id"] = "SC-SYNTHETIC-EDGE-BAD-SCHEMA-VERSION"
    bad_schema_case["observations"][0]["schema_version"] = "0.9.0-synthetic"
    bad_schema_result = evaluate_case(bad_schema_case)
    assert bad_schema_result["disposition"] == "refused"
    assert bad_schema_result["rejection_reason"] == "missing_provenance"

    # Edge: null raw_value or missing required provenance field is refused as missing_provenance
    bad_raw_case = copy.deepcopy(CASES_BY_ID["SC-03-INDEPENDENT-CORROBORATION"])
    bad_raw_case["case_id"] = "SC-SYNTHETIC-EDGE-NULL-RAW"
    bad_raw_case["observations"][0]["raw_value"] = None
    bad_raw_result = evaluate_case(bad_raw_case)
    assert bad_raw_result["disposition"] == "refused"
    assert bad_raw_result["rejection_reason"] == "missing_provenance"

    missing_key_case = copy.deepcopy(CASES_BY_ID["SC-03-INDEPENDENT-CORROBORATION"])
    missing_key_case["case_id"] = "SC-SYNTHETIC-EDGE-MISSING-KEY"
    del missing_key_case["observations"][0]["collector_version"]
    missing_key_result = evaluate_case(missing_key_case)
    assert missing_key_result["disposition"] == "refused"
    assert missing_key_result["rejection_reason"] == "missing_provenance"

    # Edge: empty observations -> ambiguous_device_context
    empty_obs_case = copy.deepcopy(CASES_BY_ID["SC-03-INDEPENDENT-CORROBORATION"])
    empty_obs_case["case_id"] = "SC-SYNTHETIC-EDGE-EMPTY-OBSERVATIONS"
    empty_obs_case["observations"] = []
    empty_obs_result = evaluate_case(empty_obs_case)
    assert empty_obs_result["disposition"] == "refused"
    assert empty_obs_result["rejection_reason"] == "ambiguous_device_context"

    # Edge: mixed device_id across observations -> ambiguous_device_context
    mixed_dev_case = copy.deepcopy(CASES_BY_ID["SC-03-INDEPENDENT-CORROBORATION"])
    mixed_dev_case["case_id"] = "SC-SYNTHETIC-EDGE-MIXED-DEVICE-ID"
    mixed_dev_case["observations"][1]["device_id"] = "25941709-aeca-49bd-bad5-7bda6f21a621"
    mixed_dev_result = evaluate_case(mixed_dev_case)
    assert mixed_dev_result["disposition"] == "refused"
    assert mixed_dev_result["rejection_reason"] == "ambiguous_device_context"


def test_fixture_and_contract_have_no_secrets_or_live_identifiers() -> None:
    for path in (FIXTURE_PATH, DOC_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, f"unexpected secret-like pattern {pattern!r} in {path}"
    assert "synthetic" in FIXTURE_DATA["description"].lower()
