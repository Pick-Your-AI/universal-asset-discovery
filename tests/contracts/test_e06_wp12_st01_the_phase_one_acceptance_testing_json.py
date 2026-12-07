"""Contract and replay tests for phase-one-acceptance-testing.json (UAD-E06-WP12-T01-ST01, #537).

Validates the executable Phase 1 acceptance replay fixture at
`tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json`
against the parent `UAD-E06-WP12-T01` harness (`e06_phase_one_acceptance_testing.py`),
exercising every synthetic adapter case, negative control, boundary trap,
provenance/consent invariant, qualification-gap rule, and handoff bundle contract.

Python 3.12+ standard library + pytest only; 100% offline; zero `__init__.py`.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "initial-inventory"
    / "phase-one-acceptance-testing.json"
)
SPEC_PATH = (
    ROOT
    / "docs"
    / "planning"
    / "initial-inventory"
    / "phase-one-acceptance-testing.md"
)
HARNESS_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "phase-one-acceptance-testing"
    / "e06_phase_one_acceptance_testing.py"
)
ADAPTER_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "boinc-and-folding-home-adapter-integration"
    / "e06_boinc_fah_adapter_integration.py"
)


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_ADAPTER_MOD = _load_module("e06_wp12_st01_adapter_integration", ADAPTER_PATH)
_P1A_MOD = _load_module("e06_wp12_st01_phase_one_acceptance", HARNESS_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def test_fixture_metadata_digest_and_synthetic_markers() -> None:
    assert FIXTURE_PATH.is_file()
    assert FIXTURE["fixture_id"] == "phase-one-acceptance-testing.v1"
    assert FIXTURE["schema_version"] == _P1A_MOD.SCHEMA_VERSION
    assert FIXTURE["collection"] == "user_data"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["pinned_revisions"]["boinc"] == _ADAPTER_MOD.BOINC_PINNED_REVISION
    assert (
        FIXTURE["pinned_revisions"]["foldingathome"]
        == _ADAPTER_MOD.FAH_PINNED_REVISION
    )
    assert FIXTURE["expected_versions"] == {
        "schema_version": _P1A_MOD.SCHEMA_VERSION,
        "adapter_version": _P1A_MOD.EXPECTED_ADAPTER_VERSION,
    }

    expected_sha = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert _P1A_MOD.compute_fixture_digest(FIXTURE_PATH) == expected_sha
    assert len(expected_sha) == 64

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for secret_marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert secret_marker not in raw_text


def test_fixture_covers_all_required_st01_categories() -> None:
    categories = {case["requirement_category"] for case in CASES}
    required_categories = {
        "dual_adapter_inventory",
        "single_adapter_boinc",
        "single_adapter_fah",
        "fake_ipc_control_traps",
        "version_mismatch",
        "consent_denial_revocation",
        "malformed_input",
        "duplicate_late_records",
        "cross_tenant_isolation",
        "three_collections_boundary",
    }
    assert required_categories <= categories
    assert len(CASES) == len(CASES_BY_ID) >= 15


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_matches_parent_harness_expectation(case: dict[str, Any]) -> None:
    catalog_harness = _P1A_MOD._build_catalog_harness(FIXTURE.get("catalog_seed"))
    traffic_trap = _P1A_MOD.ExternalTrafficTrap()
    work_trap = _P1A_MOD.WorkExecutionTrap()

    actual = _P1A_MOD.evaluate_case(
        case,
        catalog_harness=catalog_harness,
        traffic_trap=traffic_trap,
        work_trap=work_trap,
    )

    for key, expected_val in case["expected"].items():
        assert actual.get(key) == expected_val, f"{case['case_id']}.{key}"
    assert actual["external_traffic_calls"] == 0
    assert actual["work_execution_calls"] == 0
    assert actual["may_execute_in_phase_1"] is False
    assert traffic_trap.count == 0
    assert work_trap.count == 0


def test_replay_matrix_bundle_and_handoff_invariants() -> None:
    bundle_first = _P1A_MOD.run_acceptance_matrix(FIXTURE_PATH)
    bundle_second = _P1A_MOD.run_acceptance_matrix(FIXTURE_PATH)

    assert bundle_first["fixture_id"] == FIXTURE["fixture_id"]
    assert bundle_first["fixture_sha256"] == _P1A_MOD.compute_fixture_digest(FIXTURE_PATH)
    assert bundle_first["case_count"] == len(CASES)
    assert bundle_first["unexpected_outputs"] == []
    assert (
        bundle_first["admitted_count"] + bundle_first["refused_or_denied_count"]
        == len(CASES)
    )
    assert bundle_first["admitted_count"] >= 5
    assert bundle_first["refused_or_denied_count"] >= 10
    assert bundle_first["external_traffic_calls"] == 0
    assert bundle_first["work_execution_calls"] == 0
    assert bundle_first["gaps_counted_as_pass"] == 0

    handoff = bundle_first["handoff"]
    assert handoff["producer_role"] == "INTEGRATION_TESTER"
    assert handoff["release_acceptance_owner"] == "RELEASE_MANAGER"
    assert handoff["dot_4_gate_status"] == "deferred_to_release_owner"
    assert handoff["final_phase_1_acceptance_claimed"] is False
    assert set(handoff["evidence_grades_present"]) <= set(
        _P1A_MOD.ALLOWED_EVIDENCE_GRADES
    )
    assert "approved-native" not in handoff["evidence_grades_present"]

    assert _P1A_MOD.export_handoff_bundle(bundle_first) == _P1A_MOD.export_handoff_bundle(
        bundle_second
    )


def test_dual_and_partial_adapter_paths_preserve_lineage_and_facets() -> None:
    catalog_harness = _P1A_MOD._build_catalog_harness(FIXTURE.get("catalog_seed"))

    dual_res = _P1A_MOD.evaluate_case(
        CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"],
        catalog_harness=catalog_harness,
    )
    dual_device = dual_res["inventory_report"]["devices"][0]
    assert dual_device["unavailable_facets"] == []
    assert dual_device["facets"]["catalog"]["subject_id"] == "synthetic-gpu-9000"
    assert dual_device["facets"]["benchmark"]["normalized_value"] == 2.5e9
    evidence_by_source = {
        ev["source_id"]: ev for ev in dual_device["source_evidence"]
    }
    assert set(evidence_by_source) == {"synthetic:boinc", "synthetic:foldingathome"}
    assert evidence_by_source["synthetic:boinc"]["source_record_id"] == "boinc-rec-001"
    assert evidence_by_source["synthetic:foldingathome"]["source_record_id"] == "fah-rec-001"

    boinc_only = _P1A_MOD.evaluate_case(
        CASES_BY_ID["P1A-02-BOINC-ONLY-FAH-ABSENT"],
        catalog_harness=catalog_harness,
    )
    assert boinc_only["status"] == "partial"
    assert boinc_only["fah_status"] == "unavailable"
    assert boinc_only["unavailable_facets"] == ["benchmark", "catalog", "compute", "gpu"]

    fah_only = _P1A_MOD.evaluate_case(
        CASES_BY_ID["P1A-03-FAH-ONLY-BOINC-ACCESS-DENIED"],
        catalog_harness=catalog_harness,
    )
    assert fah_only["status"] == "partial"
    assert fah_only["boinc_status"] == "unavailable"
    assert fah_only["unavailable_facets"] == ["benchmark", "catalog", "compute", "cpu"]


def test_negative_controls_fake_ipc_and_control_traps() -> None:
    traps_case = CASES_BY_ID["P1A-04-FAKE-IPC-CONTROL-TRAPS"]
    traps_res = _P1A_MOD.evaluate_case(traps_case)
    assert traps_res["disposition"] == "refused"
    assert traps_res["reason"] == "control_trap_blocked"
    assert traps_res["inventory_device_count"] == 0
    assert traps_res["outbound_allowlisted_count"] == 0
    assert len(traps_res["control_log_entries"]) == 9

    injected = copy.deepcopy(CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"])
    injected["input"]["ipc_traps"] = ["ipc_fake_control_probe"]
    injected_res = _P1A_MOD.evaluate_case(injected)
    assert injected_res["disposition"] == "refused"
    assert injected_res["reason"] == "control_trap_blocked"
    assert "ipc:ipc_fake_control_probe" in injected_res["control_log_entries"]
    assert injected_res["inventory_device_count"] == 0


def test_negative_controls_version_mismatch_all_layers() -> None:
    base = CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"]

    bad_adapter = copy.deepcopy(base)
    bad_adapter["input"]["adapter_version"] = "9.9.9-test"
    res_adapter = _P1A_MOD.evaluate_case(bad_adapter)
    assert (res_adapter["disposition"], res_adapter["status"], res_adapter["reason"]) == (
        "refused",
        "unsupported",
        "version_mismatch",
    )

    bad_boinc_ver = copy.deepcopy(base)
    bad_boinc_ver["input"]["adapters"]["boinc"]["schema_version"] = "2.0.0"
    res_boinc = _P1A_MOD.evaluate_case(bad_boinc_ver)
    assert (res_boinc["disposition"], res_boinc["status"], res_boinc["reason"]) == (
        "refused",
        "unsupported",
        "version_mismatch",
    )

    bad_obs_ver = copy.deepcopy(CASES_BY_ID["P1A-12-DUPLICATE-EXACT-RETRY"])
    bad_obs_ver["input"]["observations"][0]["adapter_version"] = "0.0.1-test"
    res_obs = _P1A_MOD.evaluate_case(bad_obs_ver)
    assert (res_obs["disposition"], res_obs["status"], res_obs["reason"]) == (
        "refused",
        "unsupported",
        "version_mismatch",
    )


def test_negative_controls_consent_states_and_missing_evidence() -> None:
    base = CASES_BY_ID["P1A-09-CONSENT-WITHOUT-EVIDENCE"]

    absent_consent = copy.deepcopy(base)
    absent_consent["input"]["consent"] = {"state": "absent"}
    res_absent = _P1A_MOD.evaluate_case(absent_consent)
    assert (res_absent["disposition"], res_absent["status"], res_absent["reason"]) == (
        "refused",
        "denied",
        "consent_absent",
    )

    non_mapping_consent = copy.deepcopy(base)
    non_mapping_consent["input"]["consent"] = "granted"
    res_non_map = _P1A_MOD.evaluate_case(non_mapping_consent)
    assert (res_non_map["disposition"], res_non_map["status"], res_non_map["reason"]) == (
        "refused",
        "refused",
        "missing_consent_evidence",
    )

    bogus_consent = copy.deepcopy(base)
    bogus_consent["input"]["consent"] = {"state": "synthetic_invalid_state"}
    res_bogus = _P1A_MOD.evaluate_case(bogus_consent)
    assert (res_bogus["disposition"], res_bogus["status"], res_bogus["reason"]) == (
        "refused",
        "refused",
        "invalid_consent_state",
    )


def test_negative_controls_malformed_inputs_placeholders_and_nan() -> None:
    placeholder_case = copy.deepcopy(CASES_BY_ID["P1A-12-DUPLICATE-EXACT-RETRY"])
    placeholder_case["input"]["observations"][0]["source_record_id"] = "unknown-record"
    res_placeholder = _P1A_MOD.evaluate_case(placeholder_case)
    assert res_placeholder["disposition"] == "refused"
    assert res_placeholder["reason"] == "malformed_input"
    assert res_placeholder["inventory_device_count"] == 0

    bad_timestamp = copy.deepcopy(CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"])
    bad_timestamp["input"]["as_of"] = "2026-06-15T12:30:00"
    res_ts = _P1A_MOD.evaluate_case(bad_timestamp)
    assert res_ts["disposition"] == "refused"
    assert res_ts["reason"] == "malformed_input"

    nan_bench = copy.deepcopy(CASES_BY_ID["P1A-11-MALFORMED-INVALID-BENCHMARK"])
    nan_bench["input"]["benchmark"]["measurement"]["value"] = math.nan
    res_nan = _P1A_MOD.evaluate_case(nan_bench)
    assert res_nan["disposition"] == "refused"
    assert res_nan["reason"] == "invalid_measurement_value"


def test_negative_controls_three_collections_boundary_and_traps() -> None:
    software_leak = copy.deepcopy(CASES_BY_ID["P1A-15-THREE-COLLECTIONS-CATALOG-BOUNDARY"])
    software_leak["input"]["catalog_observation"] = {
        "target_collection": "software_catalog",
        "device_uuid": "11111111-1111-4111-8111-111111111199",
        "raw_value": "synthetic-raw-unit-telemetry",
    }
    res_leak = _P1A_MOD.evaluate_case(software_leak)
    assert res_leak["disposition"] == "refused"
    assert res_leak["reason"] == "catalog_boundary_violation"
    assert res_leak["inventory_device_count"] == 0

    traffic_trap = _P1A_MOD.ExternalTrafficTrap()
    work_trap = _P1A_MOD.WorkExecutionTrap()
    with pytest.raises(RuntimeError, match="unexpected external traffic"):
        traffic_trap.record("https://synthetic.example.invalid")
    with pytest.raises(RuntimeError, match="unexpected work execution"):
        work_trap.record("synthetic_work_unit")


def test_negative_controls_qualification_gaps_and_tampered_fixture(tmp_path: Path) -> None:
    gaps = copy.deepcopy(FIXTURE["qualification_gaps"])
    _P1A_MOD.validate_qualification_gaps(gaps)

    gap_pass = copy.deepcopy(gaps)
    gap_pass[0]["counts_as_pass"] = True
    with pytest.raises(_P1A_MOD.AcceptanceMatrixError, match="counts_as_pass=false"):
        _P1A_MOD.validate_qualification_gaps(gap_pass)

    with pytest.raises(_P1A_MOD.AcceptanceMatrixError, match="non-empty"):
        _P1A_MOD.validate_qualification_gaps([])

    bad_fixture = copy.deepcopy(FIXTURE)
    bad_fixture["synthetic_only"] = False
    bad_fixture_path = tmp_path / "tampered-synthetic.json"
    bad_fixture_path.write_text(json.dumps(bad_fixture), encoding="utf-8")
    with pytest.raises(_P1A_MOD.AcceptanceMatrixError, match="synthetic_only=true"):
        _P1A_MOD.run_acceptance_matrix(bad_fixture_path)

    bad_pii = copy.deepcopy(FIXTURE)
    bad_pii["contains_real_pii_or_serials"] = True
    bad_pii_path = tmp_path / "tampered-pii.json"
    bad_pii_path.write_text(json.dumps(bad_pii), encoding="utf-8")
    with pytest.raises(_P1A_MOD.AcceptanceMatrixError, match="contains_real_pii_or_serials=false"):
        _P1A_MOD.run_acceptance_matrix(bad_pii_path)

    bad_pin = copy.deepcopy(FIXTURE)
    bad_pin["pinned_revisions"]["boinc"] = "0" * 40
    bad_pin_path = tmp_path / "tampered-pin.json"
    bad_pin_path.write_text(json.dumps(bad_pin), encoding="utf-8")
    with pytest.raises(_P1A_MOD.AcceptanceMatrixError, match="boinc pinned revision mismatch"):
        _P1A_MOD.run_acceptance_matrix(bad_pin_path)

    actual = _P1A_MOD.evaluate_case(
        CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"],
        catalog_harness=_P1A_MOD._build_catalog_harness(FIXTURE.get("catalog_seed")),
    )
    tampered_expected = copy.deepcopy(CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"]["expected"])
    tampered_expected["reason"] = "synthetic_tampered_reason"
    mismatches = _P1A_MOD._diff_expected(actual, tampered_expected)
    assert len(mismatches) == 1
    assert "reason:" in mismatches[0]


def test_doc_spec_parity_with_fixture_cases_and_gaps() -> None:
    doc_text = SPEC_PATH.read_text(encoding="utf-8")
    for case in CASES:
        assert case["case_id"] in doc_text, case["case_id"]
    for gap in FIXTURE["qualification_gaps"]:
        assert gap["gap_id"] in doc_text, gap["gap_id"]
    assert "#537" in doc_text
