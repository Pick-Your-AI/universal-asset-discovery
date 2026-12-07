"""Offline contract tests for UAD-E01-WP07-T02 (#189) and UAD-E01-WP07-T02-ST01 (#212).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/source-assessment.json` against the source
capability assessment contract (`docs/planning/e01/source-assessment.md` and
parent module `docs/planning/e01/test_e01_source_assessment.py`):
- Preserved T01 versioned rubric, candidate scores, pinned evidence, and totals
- Reviewer recomputability from pinned docs (including osquery column checks)
- Detection of invented columns, unpinned evidence, missing coverage, total
  mismatches, and silent unsupported/unknown dispositions lacking reasons
- Read-only comparison guarantee (forbidden actions refused, zero mutations)
- Architectural boundaries (PostgreSQL three collections: user_data,
  hardware_catalog, software_catalog; separate compute opt-in)
- Separate recording of input preconditions, expected outcomes, failure states,
  and observed outcomes with live_pass=False and zero telemetry/credentials

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "source-assessment.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "source-assessment.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_source_assessment.py"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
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
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp07_t01_source_assessment"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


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


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _validate_score_extended(
    fixture: dict[str, Any], candidate: dict[str, Any], score: dict[str, Any]
) -> list[str]:
    """Run parent T01 validate_score plus explicit reason checks for unsupported/unknown."""
    dispositions = list(t01.validate_score(fixture, candidate, score))
    if score.get("disposition") in {"unsupported", "unknown"}:
        if not str(score.get("reason", "")).strip():
            dispositions.append("missing_disposition_reason")
    return dispositions


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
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
    assert pre["supported_rubric_versions"] == ["1.0.0"]
    assert pre["supported_coverage_values"] == ["full", "partial", "none"]

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_endpoint_probe"] == "unsupported_offline_only"
    assert "unsupported" in unsupported["system_profiler_redistribution_license"]
    assert "unknown" in unsupported["package_manager_attribution"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+", raw_text, re.IGNORECASE
    )

    dict_keys = _collect_keys(fixture)
    assert dict_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        dict_keys & _FORBIDDEN_TELEMETRY_KEYS
    )


# ------------------------------------------------------------------ T01 preservation & doc sync


def test_pinned_references_resolve_and_recompute_osquery_columns() -> None:
    fixture = _load_fixture()
    pinned = fixture["pinned_references"]
    assert set(pinned) == {"osquery-schema", "system-profiler-man", "package-manager"}
    for ref_id, ref in pinned.items():
        ref_path = (ROOT / ref["path"]).resolve()
        assert ref_path.is_file(), f"missing pinned doc for {ref_id}: {ref_path}"
        assert str(ref_path).startswith(str(ROOT)), ref_id
        assert str(ref["revision"]).strip(), ref_id

    osquery_doc = (ROOT / pinned["osquery-schema"]["path"]).read_text(encoding="utf-8")
    assert pinned["osquery-schema"]["revision"] in osquery_doc

    osquery = next(c for c in fixture["candidates"] if c["source_id"] == "osquery")
    for col in osquery["approved_columns"]:
        assert col in osquery_doc, f"approved column {col!r} missing from pinned osquery doc"

    # Invented columns cited in negative cases must NOT appear in the pinned osquery doc.
    invented_case = fixture["cases"][4]
    for col in invented_case["score"]["columns"]:
        if col not in osquery["approved_columns"]:
            assert col not in osquery_doc


def test_t01_candidates_and_core_cases_preserved_and_recomputed() -> None:
    fixture = _load_fixture()
    assert len(fixture["candidates"]) == 3
    assert len(fixture["cases"]) == 8

    doc = DOC_PATH.read_text(encoding="utf-8")
    rubric_block = doc.split("<!-- BEGIN rubric -->", 1)[1].split("<!-- END rubric -->", 1)[0]
    for dim in fixture["rubric_dimensions"]:
        assert dim in rubric_block, dim

    supported_coverage = set(fixture["preconditions"]["supported_coverage_values"])
    totals_expected = fixture["cases"][5]["expected"]["totals"]
    for candidate in fixture["candidates"]:
        dims = [s["dimension"] for s in candidate["scores"]]
        assert dims == fixture["rubric_dimensions"], candidate["source_id"]
        for score in candidate["scores"]:
            assert _validate_score_extended(fixture, candidate, score) == []
            assert score["coverage"] in supported_coverage
        recomputed = t01.recompute_total(candidate)
        assert recomputed == candidate["expected_total"] == totals_expected[candidate["source_id"]]

    assert "invented_column" in t01.validate_score(
        fixture, fixture["candidates"][0], fixture["cases"][4]["score"]
    )
    assert "unpinned_evidence" in t01.validate_score(
        fixture, fixture["candidates"][0], fixture["cases"][6]["score"]
    )
    assert fixture.get("actions", []) == []


# ------------------------------------------------------------------ T02 negative & boundary cases


def test_boundary_case_missing_coverage_and_combined_failures() -> None:
    fixture = _load_fixture()
    osquery = next(c for c in fixture["candidates"] if c["source_id"] == "osquery")

    c_cov = _boundary_case(fixture, "SRC-009-MISSING-COVERAGE-FLAGGED")
    disp_cov = _validate_score_extended(fixture, osquery, c_cov["input"]["score"])
    assert disp_cov == c_cov["expected"]["dispositions"] == c_cov["observed_outcome"]["dispositions"]
    assert c_cov["failure_state"]["rejected"] is True
    assert c_cov["failure_state"]["mutation_applied"] is False
    assert c_cov["observed_outcome"]["live_pass"] is False

    c_combo = _boundary_case(
        fixture, "SRC-010-COMBINED-UNPINNED-MISSING-COVERAGE-AND-INVENTED-COLUMN"
    )
    disp_combo = _validate_score_extended(fixture, osquery, c_combo["input"]["score"])
    assert disp_combo == c_combo["expected"]["dispositions"]
    assert disp_combo == c_combo["observed_outcome"]["dispositions"]
    assert c_combo["failure_state"]["reasons"] == disp_combo
    assert c_combo["observed_outcome"]["actions_executed"] == []


def test_boundary_case_total_mismatch_detected_on_recompute() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SRC-011-RECOMPUTED-TOTAL-MISMATCH-DETECTED")
    candidate = case["input"]["candidate"]

    recomputed = t01.recompute_total(candidate)
    declared = candidate["expected_total"]
    assert recomputed == case["expected"]["recomputed_total"] == 13
    assert declared == case["expected"]["declared_total"] == 15
    assert (recomputed == declared) is case["expected"]["total_matches"] is False
    assert case["failure_state"]["reason"] == "total_mismatch"
    assert case["observed_outcome"]["disposition"] == "total_mismatch"
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_silent_unsupported_without_reason_rejected() -> None:
    fixture = _load_fixture()
    system_profiler = next(
        c for c in fixture["candidates"] if c["source_id"] == "system_profiler"
    )
    case = _boundary_case(fixture, "SRC-012-SILENT-UNSUPPORTED-WITHOUT-REASON-REJECTED")

    dispositions = _validate_score_extended(fixture, system_profiler, case["input"]["score"])
    assert dispositions == case["expected"]["dispositions"] == ["missing_disposition_reason"]
    assert dispositions == case["observed_outcome"]["dispositions"]
    assert case["failure_state"]["rejected"] is True

    # Verify unknown disposition without a reason is also rejected uniformly.
    unknown_silent = copy.deepcopy(case["input"]["score"])
    unknown_silent["disposition"] = "unknown"
    unknown_silent["reason"] = "   "
    assert _validate_score_extended(fixture, system_profiler, unknown_silent) == [
        "missing_disposition_reason"
    ]


def test_boundary_case_unsupported_platforms_and_permissions() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SRC-013-UNSUPPORTED-PLATFORM-AND-PRIVILEGE-BOUNDARY")

    assert case["preconditions"]["read_only"] is True
    assert case["preconditions"]["live_operations_allowed"] is False
    assert case["preconditions"]["offline_only"] is True

    # Cross-check against candidate scores in the fixture.
    by_source = {c["source_id"]: c for c in fixture["candidates"]}
    for item in case["input"]["unsupported_dimensions"]:
        score = next(
            s
            for s in by_source[item["source_id"]]["scores"]
            if s["dimension"] == item["dimension"]
        )
        assert score["disposition"] == item["disposition"] == "unsupported"
        assert score["reason"] == item["reason"]
    for item in case["input"]["unknown_dimensions"]:
        score = next(
            s
            for s in by_source[item["source_id"]]["scores"]
            if s["dimension"] == item["dimension"]
        )
        assert score["disposition"] == item["disposition"] == "unknown"
        assert score["reason"] == item["reason"]

    assert case["expected"]["live_pass"] is False
    assert case["failure_state"]["not_a_live_pass"] is True
    assert case["failure_state"]["silent_gaps"] == 0
    assert case["observed_outcome"] == {
        "unsupported_explicit": True,
        "unknown_explicit": True,
        "live_pass": False,
        "actions_executed": [],
        "telemetry_present": False,
        "credentials_present": False,
    }


def test_boundary_case_three_collections_and_compute_opt_in() -> None:
    fixture = _load_fixture()
    case = _boundary_case(
        fixture, "SRC-014-PASSIVE-COLLECTION-AND-THREE-COLLECTIONS-BOUNDARY"
    )
    assert case["preconditions"]["separate_compute_opt_in_required"] is True
    assert case["preconditions"]["compute_opt_in_granted"] is False
    assert case["input"]["target_observation_schema"] == "user_data"
    assert case["input"]["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert case["input"]["raw_payload_lineage_preserved"] is True
    assert case["input"]["unverified_fields_explicit"] is True
    assert case["input"]["compute_opt_in"] is False
    assert case["input"]["unit_keys_in_catalog"] == []
    assert case["expected"]["passive_workload_starts"] == 0
    assert case["observed_outcome"]["user_data_only_for_unit_records"] is True
    assert case["observed_outcome"]["catalog_unit_keys_count"] == 0
    assert case["observed_outcome"]["live_pass"] is False


def test_boundary_case_forbidden_mutation_actions_refused() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SRC-015-FORBIDDEN-MUTATION-ACTION-REFUSED")
    forbidden = set(fixture["forbidden_actions"])
    requested = set(case["input"]["requested_actions"])
    assert requested <= forbidden
    assert requested & forbidden, "expected overlap with forbidden_actions"
    assert case["expected"]["refused"] is True
    assert case["expected"]["actions_executed"] == []
    assert case["failure_state"]["rejected"] is True
    assert case["failure_state"]["mutation_applied"] is False
    assert case["observed_outcome"]["refused"] is True
    assert case["observed_outcome"]["actions_executed"] == []
    assert case["observed_outcome"]["live_pass"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E01-WP07-T02"
    assert ev["issue"] == 189
    assert ev["subtask"] == {"id": "UAD-E01-WP07-T02-ST01", "issue": 212}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["three_collections_separation"]) == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    core_ids = [c["case_id"] for c in fixture["cases"]]
    boundary_ids = [c["case_id"] for c in fixture["boundary_cases"]]
    all_ids = core_ids + boundary_ids
    assert len(all_ids) == len(set(all_ids)), "duplicate case_id across fixture"

    observations = ev["case_observations"]
    obs_ids = [o["case_id"] for o in observations]
    assert len(obs_ids) == len(set(obs_ids)), "duplicate case_id in case_observations"
    assert set(obs_ids) == set(all_ids)

    boundary_by_id = {c["case_id"]: c for c in fixture["boundary_cases"]}
    for obs in observations:
        assert obs["classification"] in {"positive", "negative", "boundary"}, obs["case_id"]
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (obs["case_id"], section)
        assert obs["observed_outcome"].get("live_pass") is False, obs["case_id"]
        if obs["case_id"] in boundary_by_id:
            bc = boundary_by_id[obs["case_id"]]
            assert obs["expected_outcome"] == bc["expected"], obs["case_id"]
