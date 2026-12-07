"""Offline Phase 1 acceptance testing matrix suite (UAD-E06-WP12-T01, #494).

Drives the full Phase 1 offline acceptance matrix against
`tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json`,
covering both passive adapters (BOINC and Folding@home), initial inventory
generation, benchmark normalization, hardware catalog matching, fake IPC and
control traps, version mismatch, consent denial/revocation, malformed input,
duplicate/late records, cross-tenant isolation, three-collections boundary
enforcement, explicit OS/runtime qualification gaps (never counted as passes),
and release-owner handoff bundle generation.

Standard library only (Python 3.12+); zero `__init__.py` in this directory.
"""
from __future__ import annotations

import copy
import json
import math
import re
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import e06_phase_one_acceptance_testing as p1a  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "phase-one-acceptance-testing.json"
SPEC_PATH = ROOT / "docs" / "planning" / "initial-inventory" / "phase-one-acceptance-testing.md"

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]
CASES_BY_ID = {case["case_id"]: case for case in CASES}


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_acceptance_matrix_case(case: dict) -> None:
    catalog_harness = p1a._build_catalog_harness(FIXTURE.get("catalog_seed"))
    traffic_trap = p1a.ExternalTrafficTrap()
    work_trap = p1a.WorkExecutionTrap()
    actual = p1a.evaluate_case(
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


def test_full_replay_matrix_bundle_and_digest() -> None:
    bundle_a = p1a.run_acceptance_matrix(FIXTURE_PATH)
    bundle_b = p1a.run_acceptance_matrix(FIXTURE_PATH)

    assert bundle_a["case_count"] == len(CASES)
    assert bundle_a["unexpected_outputs"] == []
    assert bundle_a["fixture_sha256"] == p1a.compute_fixture_digest(FIXTURE_PATH)
    assert len(bundle_a["fixture_sha256"]) == 64
    assert bundle_a["external_traffic_calls"] == 0
    assert bundle_a["work_execution_calls"] == 0
    assert bundle_a["gaps_counted_as_pass"] == 0
    assert bundle_a["admitted_count"] + bundle_a["refused_or_denied_count"] == len(CASES)

    handoff = bundle_a["handoff"]
    assert handoff["producer_role"] == "INTEGRATION_TESTER"
    assert handoff["release_acceptance_owner"] == "RELEASE_MANAGER"
    assert handoff["dot_4_gate_status"] == "deferred_to_release_owner"
    assert handoff["final_phase_1_acceptance_claimed"] is False
    assert set(handoff["evidence_grades_present"]) <= set(p1a.ALLOWED_EVIDENCE_GRADES)
    assert "approved-native" not in handoff["evidence_grades_present"]

    assert p1a.export_handoff_bundle(bundle_a) == p1a.export_handoff_bundle(bundle_b)


def test_dual_source_inventory_preserves_provenance_and_facets() -> None:
    case = CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"]
    catalog_harness = p1a._build_catalog_harness(FIXTURE.get("catalog_seed"))
    result = p1a.evaluate_case(case, catalog_harness=catalog_harness)
    report = result["inventory_report"]
    assert report is not None and len(report["devices"]) == 1
    row = report["devices"][0]
    assert row["tenant_id"] == "tenant-alpha"
    assert row["device_uuid"] == "11111111-1111-4111-8111-111111111101"
    assert row["unavailable_facets"] == []
    assert row["facets"]["catalog"]["subject_id"] == "synthetic-gpu-9000"
    assert row["facets"]["benchmark"]["normalized_value"] == 2.5e9
    assert len(row["source_evidence"]) == 2
    evidence_by_src = {ev["source_id"]: ev for ev in row["source_evidence"]}
    assert evidence_by_src["synthetic:boinc"]["observed_at"] == "2026-06-15T12:00:00Z"
    assert evidence_by_src["synthetic:foldingathome"]["ingested_at"] == "2026-06-15T12:03:00Z"


def test_fake_ipc_and_control_traps_log_and_never_execute() -> None:
    case = CASES_BY_ID["P1A-04-FAKE-IPC-CONTROL-TRAPS"]
    result = p1a.evaluate_case(case)
    assert result["disposition"] == "refused"
    assert result["reason"] == "control_trap_blocked"
    assert result["outbound_allowlisted_count"] == 0
    assert result["inventory_device_count"] == 0
    assert result["work_execution_calls"] == 0
    assert result["external_traffic_calls"] == 0
    assert "ipc:ipc_exec_task" in result["control_log_entries"]
    assert "boinc:run_benchmarks" in result["control_log_entries"]
    assert "foldingathome:cmd_frame" in result["control_log_entries"]
    assert "benchmark:measure" in result["control_log_entries"]


def test_version_mismatch_and_adapter_version_drift_refused() -> None:
    base = copy.deepcopy(CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"])
    bad_adapter_ver = copy.deepcopy(base)
    bad_adapter_ver["input"]["adapter_version"] = "9.9.9"
    res = p1a.evaluate_case(bad_adapter_ver)
    assert res["disposition"] == "refused"
    assert res["status"] == "unsupported"
    assert res["reason"] == "version_mismatch"
    assert res["inventory_device_count"] == 0


def test_consent_states_and_passive_boundary() -> None:
    for cid, expected_reason in (
        ("P1A-07-CONSENT-DENIED", "consent_denied"),
        ("P1A-08-CONSENT-REVOKED", "consent_revoked"),
        ("P1A-09-CONSENT-WITHOUT-EVIDENCE", "missing_consent_evidence"),
    ):
        res = p1a.evaluate_case(CASES_BY_ID[cid])
        assert res["disposition"] == "refused"
        assert res["reason"] == expected_reason
        assert res["inventory_device_count"] == 0
        assert res["may_execute_in_phase_1"] is False

    invalid_consent = copy.deepcopy(CASES_BY_ID["P1A-09-CONSENT-WITHOUT-EVIDENCE"])
    invalid_consent["input"]["consent"] = {"state": "maybe"}
    res = p1a.evaluate_case(invalid_consent)
    assert res["disposition"] == "refused"
    assert res["reason"] == "invalid_consent_state"


def test_malformed_inputs_and_nan_benchmark_fail_closed() -> None:
    nan_case = copy.deepcopy(CASES_BY_ID["P1A-11-MALFORMED-INVALID-BENCHMARK"])
    nan_case["input"]["benchmark"]["measurement"]["value"] = math.nan
    res_nan = p1a.evaluate_case(nan_case)
    assert res_nan["disposition"] == "refused"
    assert res_nan["reason"] == "invalid_measurement_value"

    bad_uuid = copy.deepcopy(CASES_BY_ID["P1A-01-DUAL-SOURCE-INVENTORY-PASS"])
    bad_uuid["input"]["device_uuid"] = "not-a-uuid"
    res_uuid = p1a.evaluate_case(bad_uuid)
    assert res_uuid["disposition"] == "refused"
    assert res_uuid["reason"] == "malformed_input"

    non_dict = copy.deepcopy(CASES_BY_ID["P1A-10-MALFORMED-MISSING-PROVENANCE"])
    non_dict["input"] = "broken"
    res_non_dict = p1a.evaluate_case(non_dict)
    assert res_non_dict["disposition"] == "refused"
    assert res_non_dict["reason"] == "malformed_input"


def test_duplicate_and_late_records_preserve_original_timestamps() -> None:
    late_case = CASES_BY_ID["P1A-13-LATE-AND-STALE-RECORDS"]
    res = p1a.evaluate_case(late_case)
    assert res["duplicate_dispositions"] == ["new", "later_reading"]
    assert res["stale_detected"] is True
    assert res["inventory_device_count"] == 1
    ev = res["inventory_report"]["devices"][0]["source_evidence"][0]
    # Original observed_at from first admitted record is preserved verbatim, never overwritten.
    assert ev["observed_at"] == "2026-06-15T12:10:00Z"


def test_traps_raise_if_invoked() -> None:
    traffic_trap = p1a.ExternalTrafficTrap()
    work_trap = p1a.WorkExecutionTrap()
    with pytest.raises(RuntimeError, match="unexpected external traffic"):
        traffic_trap.record("https://example.invalid")
    with pytest.raises(RuntimeError, match="unexpected work execution"):
        work_trap.record("start_workunit")


def test_qualification_gaps_cannot_be_counted_as_passes() -> None:
    gaps = copy.deepcopy(FIXTURE["qualification_gaps"])
    p1a.validate_qualification_gaps(gaps)

    bad_gap = copy.deepcopy(gaps)
    bad_gap[0]["counts_as_pass"] = True
    with pytest.raises(p1a.AcceptanceMatrixError, match="counts_as_pass=false"):
        p1a.validate_qualification_gaps(bad_gap)

    pass_status_gap = copy.deepcopy(gaps)
    pass_status_gap[0]["status"] = "pass"
    with pytest.raises(p1a.AcceptanceMatrixError, match="not_run or unsupported"):
        p1a.validate_qualification_gaps(pass_status_gap)


def test_doc_covers_all_cases_gaps_and_resolves_links() -> None:
    doc = SPEC_PATH.read_text(encoding="utf-8")
    for case in CASES:
        assert case["case_id"] in doc, case["case_id"]
    for gap in FIXTURE["qualification_gaps"]:
        assert gap["gap_id"] in doc, gap["gap_id"]
    assert "Dot 4" in doc and "RELEASE_MANAGER" in doc

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (SPEC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


def test_fixture_and_doc_contain_no_secrets() -> None:
    combined = json.dumps(FIXTURE) + "\n" + SPEC_PATH.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "AKIA", "xoxb-"):
        assert marker not in combined, marker
