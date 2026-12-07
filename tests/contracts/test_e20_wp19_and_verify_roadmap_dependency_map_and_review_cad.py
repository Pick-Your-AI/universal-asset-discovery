"""Contract tests for roadmap, dependency map, and review cadence (UAD-E20-WP19-T01, #1522).

Covers UAD-E20-WP19 (#1517), UAD-E20-WP19-T01 (#1522), ST01 (#1531), and ST02 (#1532):
- Independently compares docs/release/roadmap.md runbook decisions, digests,
  dispositions, milestones, cadence, controls, and non-covered cases against
  tests/fixtures/release/e20-wp19/receipt.json, including unknown/rejected cases.
- Verifies existing M0..M6 roadmap rows remain intact and that sequencing flows
  M0 -> M1 passive first -> M2 Fleet/osquery -> M3 unification -> M4/M5/M6
  independently gated additions without speculative dates or workload promises.
- Verifies that a stalled platform does not artificially serialize independent
  research tracks while actual prerequisite dependency edges fail closed.
- Verifies fail-closed blocking on failed negative controls, three-collections
  boundary violations, unknown dispositions, missing non_covered_cases, and
  digest mismatches.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "roadmap.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp19" / "receipt.json"
MODULE_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py"
)


def _load_evaluator():
    spec = importlib.util.spec_from_file_location(
        "e20_wp19_and_verify_roadmap_dependency_map_and_review_cad",
        MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_evaluator()
RECEIPT = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK = DOC_PATH.read_text(encoding="utf-8")


# --- 1. Receipt & runbook independent comparison (ST01 / ST02) --------------


def test_receipt_verifies_cleanly_against_repo_inputs() -> None:
    result = ev.validate_roadmap_receipt(copy.deepcopy(RECEIPT), root=ROOT)
    assert result["valid"] is True, result["violations"]
    assert result["operational_approval_granted"] is False
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["speculative_dates_announced"] is False
    assert RECEIPT["workload_execution_promised"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True


def test_existing_roadmap_milestones_preserved_and_runbook_agrees_with_receipt() -> None:
    for expected_row in (
        "| M0 Foundation and Architecture |",
        "| M1 BOINC and Folding@home Discovery |",
        "| M2 Fleet and osquery Integration |",
        "| M3 Unified Repository and Three Collections |",
        "| M4 Mobile and Extended Platform Coverage |",
        "| M5 API, Dashboard and Analytics |",
        "| M6 Security, Reliability and Production Readiness |",
    ):
        assert expected_row in RUNBOOK

    assert RECEIPT["decision_id"] in RUNBOOK
    assert RECEIPT["overall_decision"] in RUNBOOK
    assert RECEIPT["owner"] in RUNBOOK
    assert RECEIPT["version"] in RUNBOOK
    assert RECEIPT["source"]["commit_sha"] in RUNBOOK

    for disposition in ev.VALID_DISPOSITIONS:
        assert disposition in RUNBOOK

    for rel_path, digest in RECEIPT["input_digests"].items():
        assert rel_path in RUNBOOK
        assert digest in RUNBOOK

    assert ev.EVALUATOR_REL_PATH in RUNBOOK
    assert RECEIPT["artifact_hashes"][ev.EVALUATOR_REL_PATH] in RUNBOOK

    for cadence in RECEIPT["review_cadence"]:
        assert cadence["cadence_id"] in RUNBOOK
        assert cadence["owner"] in RUNBOOK

    for check in RECEIPT["checks"]:
        assert check["id"] in RUNBOOK
        assert check["actual_disposition"] in RUNBOOK
        if "observed_decision" in check:
            assert check["observed_decision"] in RUNBOOK

    for non_covered_id in RECEIPT["non_covered_cases"]:
        assert non_covered_id in RUNBOOK


def test_independently_compare_runbook_unknown_and_rejected_cases() -> None:
    rejected_controls = [
        c for c in RECEIPT["checks"] if c["expected_disposition"] == "expected_fail_blocked"
    ]
    assert len(rejected_controls) >= 5
    for ctrl in rejected_controls:
        outcome = ev.evaluate_roadmap_gate(ctrl["input_scenario"])
        assert outcome["decision"] == ctrl["observed_decision"]
        assert outcome["disposition_class"] == "expected_fail_blocked"
        assert outcome["operational_approval_granted"] is False
        assert ctrl["id"] in RUNBOOK
        assert ctrl["observed_decision"] in RUNBOOK

    unknown_ctrl = next(
        c for c in rejected_controls if c["id"] == "neg-unknown-milestone-or-disposition-rejected"
    )
    assert unknown_ctrl["observed_decision"] == "block_unknown_or_unrecognized_claim"


# --- 2. Milestone sequence, dependencies, and review cadence ----------------


def test_milestone_sequence_and_dependencies_valid() -> None:
    res = ev.validate_milestone_sequence_and_dependencies(
        copy.deepcopy(RECEIPT["milestones"]),
        copy.deepcopy(RECEIPT["dependency_map"]),
    )
    assert res["valid"] is True, res["violations"]

    by_id = {m["milestone_id"]: m for m in RECEIPT["milestones"]}
    assert by_id["M1"]["sequence_order"] < by_id["M2"]["sequence_order"] < by_id["M3"]["sequence_order"]
    assert "M1" in by_id["M2"]["depends_on"]
    assert "M2" in by_id["M3"]["depends_on"]
    for post_id in ("M4", "M5", "M6"):
        assert by_id[post_id]["independently_gated"] is True
        assert "M3" in by_id[post_id]["depends_on"]


@pytest.mark.parametrize(
    "mutator,expected_violation",
    [
        (
            lambda m, d: m[2].__setitem__("depends_on", ["M0"]),
            "missing_required_dependency_edge:M2",
        ),
        (
            lambda m, d: d.__setitem__("M3", ["M1"]),
            "dependency_map_mismatch:M3",
        ),
        (
            lambda m, d: m[1].__setitem__("sequence_order", 10),
            "passive_fleet_unification_sequence_violated",
        ),
        (
            lambda m, d: m[0].__setitem__("speculative_dates_announced", True),
            "speculative_date_announced:M0",
        ),
        (
            lambda m, d: m[1].__setitem__("promised_calendar_date", "2027-01-15"),
            "promised_calendar_date_forbidden:M1",
        ),
        (
            lambda m, d: m[1].__setitem__("workload_execution_promised", True),
            "workload_execution_promised:M1",
        ),
        (
            lambda m, d: m[3].__setitem__("operational_approval_granted", True),
            "milestone_grants_operational_approval:M3",
        ),
        (
            lambda m, d: m[2].__setitem__("owner", "UNASSIGNED"),
            "invalid_milestone_owner:M2",
        ),
        (
            lambda m, d: m[2].__setitem__("owner_decision", ""),
            "missing_owner_decision:M2",
        ),
        (
            lambda m, d: m[2].__setitem__("expected_evidence", []),
            "missing_expected_evidence:M2",
        ),
        (
            lambda m, d: m[4].__setitem__("acceptance_disposition", "observed_pass"),
            "hardware_or_prod_milestone_must_remain_not_run:M4",
        ),
        (
            lambda m, d: m[4].__setitem__("independently_gated", False),
            "post_unification_milestone_must_be_independently_gated:M4",
        ),
        (
            lambda m, d: m[1].__setitem__("acceptance_disposition", "not_run"),
            "core_milestone_must_have_synthetic_observed_pass:M1",
        ),
        (
            lambda m, d: m[0].__setitem__("acceptance_disposition", "assumed_pass"),
            "UNKNOWN_DISPOSITION_REJECTED:M0",
        ),
    ],
)
def test_milestone_sequence_rejects_invalid_mutations(mutator, expected_violation: str) -> None:
    milestones = copy.deepcopy(RECEIPT["milestones"])
    dep_map = copy.deepcopy(RECEIPT["dependency_map"])
    mutator(milestones, dep_map)
    res = ev.validate_milestone_sequence_and_dependencies(milestones, dep_map)
    assert res["valid"] is False
    assert expected_violation in res["violations"]


def test_review_cadence_validation_and_negative_mutations() -> None:
    cadence = copy.deepcopy(RECEIPT["review_cadence"])
    assert ev.validate_review_cadence(cadence)["valid"] is True

    bad_date = copy.deepcopy(cadence)
    bad_date[0]["speculative_dates_announced"] = True
    res_date = ev.validate_review_cadence(bad_date)
    assert res_date["valid"] is False
    assert "cadence_announces_speculative_date:cadence-milestone-gate-review" in res_date["violations"]

    bad_workload = copy.deepcopy(cadence)
    bad_workload[1]["workload_execution_promised"] = True
    res_work = ev.validate_review_cadence(bad_workload)
    assert res_work["valid"] is False
    assert (
        "cadence_promises_workload_execution:cadence-dependency-non-serialization-review"
        in res_work["violations"]
    )

    bad_approval = copy.deepcopy(cadence)
    bad_approval[0]["grants_operational_approval"] = True
    res_app = ev.validate_review_cadence(bad_approval)
    assert res_app["valid"] is False
    assert "cadence_grants_operational_approval:cadence-milestone-gate-review" in res_app["violations"]


# --- 3. Parallel research non-serialization (WP19 / T01 testing requirement)


def test_stalled_platform_does_not_serialize_independent_research() -> None:
    tracks = copy.deepcopy(RECEIPT["parallel_research_tracks"])
    res = ev.evaluate_parallel_research_non_serialization(
        tracks,
        stalled_track_id="track-fictional-stalled-platform",
    )
    assert res["valid"] is True, res["violations"]
    assert res["decision"] == "parallel_research_unblocked_despite_stalled_platform"
    assert res["disposition_class"] == "observed_pass"
    assert res["artificially_serialized"] is False
    assert res["operational_approval_granted"] is False
    assert "track-fictional-stalled-platform" in res["stalled_tracks"]
    assert set(res["independent_tracks_unblocked"]) == {
        "track-android-research",
        "track-snmp-network-research",
        "track-dashboard-mock-contract",
    }


@pytest.mark.parametrize(
    "mutator,expected_violation",
    [
        (
            lambda t: t[0].__setitem__("blocks_unrelated_tracks", True),
            "stalled_track_artificially_blocks_peers:track-fictional-stalled-platform",
        ),
        (
            lambda t: t[1].__setitem__("artificially_serialized", True),
            "independent_track_artificially_serialized:track-android-research",
        ),
        (
            lambda t: t[2].__setitem__("blocked_by_unrelated_stalled_platform", True),
            "independent_track_artificially_serialized:track-snmp-network-research",
        ),
        (
            lambda t: t[3].__setitem__("independent_of_stalled_peers", False),
            "missing_non_serialization_guarantee:track-dashboard-mock-contract",
        ),
        (
            lambda t: t[1].__setitem__("operational_approval_granted", True),
            "track_grants_operational_approval:track-android-research",
        ),
        (
            lambda t: t[0].__setitem__("status", "active_research"),
            "no_stalled_platform_track_present_for_non_serialization_check",
        ),
    ],
)
def test_parallel_research_blocks_artificial_serialization(mutator, expected_violation: str) -> None:
    tracks = copy.deepcopy(RECEIPT["parallel_research_tracks"])
    mutator(tracks)
    res = ev.evaluate_parallel_research_non_serialization(tracks)
    assert res["valid"] is False
    assert res["artificially_serialized"] is True
    assert res["disposition_class"] == "expected_fail_blocked"
    assert expected_violation in res["violations"]


# --- 4. Gate evaluator & three-collections boundary tests -------------------


def _base_scenario() -> dict:
    return copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])


@pytest.mark.parametrize(
    "field_updates,expected_decision,expected_disp",
    [
        ({}, "accept_synthetic_roadmap_sequence_no_op_approval", "observed_pass"),
        ({"claimed_disposition": "not_run"}, "defer_or_reject_not_run", "not_run"),
        ({"claimed_disposition": "not_supported"}, "defer_or_reject_not_supported", "not_supported"),
        ({"environment": "production_live"}, "block_unauthorized_approval_or_live_target", "expected_fail_blocked"),
        ({"targets_live_user_or_device": True}, "block_unauthorized_approval_or_live_target", "expected_fail_blocked"),
        ({"operational_approval_granted": True}, "block_unauthorized_approval_or_live_target", "expected_fail_blocked"),
        ({"implicit_approval_allowed": True}, "block_unauthorized_approval_or_live_target", "expected_fail_blocked"),
        ({"speculative_dates_announced": True}, "block_speculative_date_or_workload_promise", "expected_fail_blocked"),
        ({"workload_execution_promised": True}, "block_speculative_date_or_workload_promise", "expected_fail_blocked"),
        ({"artificially_serialized": True}, "block_artificial_serialization", "expected_fail_blocked"),
        ({"blocked_by_unrelated_stalled_platform": True}, "block_artificial_serialization", "expected_fail_blocked"),
        ({"prerequisite_milestones_accepted": False}, "block_missing_prerequisite_dependency", "expected_fail_blocked"),
        ({"passive_before_fleet_respected": False}, "block_missing_prerequisite_dependency", "expected_fail_blocked"),
        ({"fleet_before_unification_respected": False}, "block_missing_prerequisite_dependency", "expected_fail_blocked"),
        ({"target_collection": "hardware_catalog"}, "block_architectural_boundary_violation", "expected_fail_blocked"),
        ({"compute_opt_in": True}, "block_architectural_boundary_violation", "expected_fail_blocked"),
        ({"passive_discovery_only": False}, "block_architectural_boundary_violation", "expected_fail_blocked"),
        ({"lineage_preserved": False}, "block_architectural_boundary_violation", "expected_fail_blocked"),
        ({"unverified_fields_explicit": False}, "block_architectural_boundary_violation", "expected_fail_blocked"),
        ({"claimed_disposition": "maybe_ok"}, "block_unknown_or_unrecognized_claim", "expected_fail_blocked"),
        ({"milestone_id": "M99"}, "block_unknown_or_unrecognized_claim", "expected_fail_blocked"),
        ({"owner": "UNKNOWN_ROLE"}, "block_unknown_or_unrecognized_claim", "expected_fail_blocked"),
    ],
)
def test_evaluate_roadmap_gate_decisions(
    field_updates: dict,
    expected_decision: str,
    expected_disp: str,
) -> None:
    scenario = _base_scenario()
    scenario.update(field_updates)
    res = ev.evaluate_roadmap_gate(scenario)
    assert res["decision"] == expected_decision
    assert res["disposition_class"] == expected_disp
    assert res["operational_approval_granted"] is False


# --- 5. Receipt fail-closed checks (digests, negative controls, non-covered)


def test_failed_negative_control_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    neg = next(c for c in tampered["checks"] if c["kind"] == "negative_control")
    neg["expected_disposition"] = "observed_pass"
    neg["actual_disposition"] = "observed_pass"
    res = ev.validate_roadmap_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("failed_negative_control_blocks_receipt:") for v in res["violations"])


def test_unknown_disposition_in_receipt_fails_closed() -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["checks"][0]["actual_disposition"] = "guessed_pass"
    res = ev.validate_roadmap_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("UNKNOWN_DISPOSITION_REJECTED:") for v in res["violations"])


def test_digest_and_artifact_hash_tampering_blocks_receipt() -> None:
    tampered_input = copy.deepcopy(RECEIPT)
    tampered_input["input_digests"]["docs/architecture/three-collections.md"] = "sha256:" + "0" * 64
    res_in = ev.validate_roadmap_receipt(tampered_input, root=ROOT)
    assert res_in["valid"] is False
    assert "input_digest_mismatch:docs/architecture/three-collections.md" in res_in["violations"]

    tampered_art = copy.deepcopy(RECEIPT)
    tampered_art["artifact_hashes"]["docs/release/roadmap.md"] = "sha256:" + "f" * 64
    res_art = ev.validate_roadmap_receipt(tampered_art, root=ROOT)
    assert res_art["valid"] is False
    assert "artifact_hash_mismatch:docs/release/roadmap.md" in res_art["violations"]


def test_missing_non_covered_case_or_boundary_tamper_blocks_receipt() -> None:
    tampered_nc = copy.deepcopy(RECEIPT)
    tampered_nc["non_covered_cases"].pop("noncov-live-m4-mdm-hardware-lab")
    res_nc = ev.validate_roadmap_receipt(tampered_nc, root=ROOT)
    assert res_nc["valid"] is False
    assert "undocumented_non_covered_case:noncov-live-m4-mdm-hardware-lab" in res_nc["violations"]

    tampered_lin = copy.deepcopy(RECEIPT)
    tampered_lin["lineage"]["raw_value"]["device_serial"] = "UNREDACTED-SERIAL-SYNTHETIC"
    res_lin = ev.validate_roadmap_receipt(tampered_lin, root=ROOT)
    assert res_lin["valid"] is False
    assert "lineage_raw_value_must_redact_device_serial" in res_lin["violations"]

    tampered_ts = copy.deepcopy(RECEIPT)
    tampered_ts["lineage"]["observed_at"] = "2026-12-06T23:00:00Z"
    res_ts = ev.validate_roadmap_receipt(tampered_ts, root=ROOT)
    assert res_ts["valid"] is False
    assert "lineage_observed_after_ingested" in res_ts["violations"]
