"""Contract tests for operational incident tabletop evidence (UAD-E20-WP14-T01, #1481).

Covers UAD-E20-WP14 (#1464), UAD-E20-WP14-T01 (#1481), ST01 (#1511), and ST02 (#1512):
- Independently compares docs/release/incident-management.md decisions,
  severity/role matrices, digests, dispositions, controls, and non-covered cases
  against tests/fixtures/release/e20-wp14/receipt.json.
- Verifies explicit owners and timezone-aware UTC timestamps across containment,
  human authorization, evidence custody, communications decision, and recovery
  validation.
- Executes an offline synthetic stale-collector and backup-restore tabletop
  drill without live traffic, verifying decision logic, stop criteria,
  three-schema isolation, source payload lineage, explicit unverified fields,
  and passive-discovery opt-in separation.
- Verifies fail-closed blocking on failed negative controls, unknown incident
  classes/severities/dispositions, missing human authorization, tampered backup
  digests, sensitive communications, and digest mismatches.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "incident-management.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp14" / "receipt.json"
MODULE_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp14_and_verify_operational_incident_tabletop_evidenc.py"
)


def _load_evaluator():
    spec = importlib.util.spec_from_file_location(
        "e20_wp14_and_verify_operational_incident_tabletop_evidenc",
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
    result = ev.validate_incident_receipt(copy.deepcopy(RECEIPT), root=ROOT)
    assert result["valid"] is True, result["violations"]
    assert result["operational_approval_granted"] is False
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True


def test_runbook_and_receipt_agree_on_decisions_digests_and_controls() -> None:
    assert RECEIPT["decision_id"] in RUNBOOK
    assert RECEIPT["overall_decision"] in RUNBOOK
    assert RECEIPT["owner"] in RUNBOOK
    assert RECEIPT["version"] in RUNBOOK
    assert RECEIPT["source"]["commit_sha"] in RUNBOOK

    for disposition in ev.VALID_DISPOSITIONS:
        assert disposition in RUNBOOK

    for iclass, matrix in RECEIPT["severity_and_roles"].items():
        assert iclass in RUNBOOK
        assert matrix == ev.INCIDENT_CLASS_MATRIX[iclass]
        assert matrix["default_severity"] in RUNBOOK
        assert matrix["containment_owner"] in RUNBOOK
        assert matrix["evidence_custody_owner"] in RUNBOOK

    for rel_path, digest in RECEIPT["input_digests"].items():
        assert rel_path in RUNBOOK
        assert digest in RUNBOOK

    assert ev.EVALUATOR_REL_PATH in RUNBOOK
    assert RECEIPT["artifact_hashes"][ev.EVALUATOR_REL_PATH] in RUNBOOK
    assert ev.DOC_REL_PATH in RECEIPT["artifact_hashes"]

    for check in RECEIPT["checks"]:
        assert check["id"] in RUNBOOK
        assert check["actual_disposition"] in RUNBOOK
        if "observed_decision" in check:
            assert check["observed_decision"] in RUNBOOK

    for non_covered_id in RECEIPT["non_covered_cases"]:
        assert non_covered_id in RUNBOOK


def test_independently_compare_unknown_and_rejected_controls() -> None:
    rejected_controls = [
        c for c in RECEIPT["checks"] if c["expected_disposition"] == "expected_fail_blocked"
    ]
    assert len(rejected_controls) >= 6
    for ctrl in rejected_controls:
        outcome = ev.evaluate_incident_tabletop(ctrl["input_scenario"])
        assert outcome["decision"] == ctrl["observed_decision"]
        assert outcome["disposition_class"] == "expected_fail_blocked"
        assert outcome["operational_approval_granted"] is False
        assert ctrl["id"] in RUNBOOK
        assert ctrl["observed_decision"] in RUNBOOK

    unknown_ctrl = next(
        c for c in rejected_controls if c["id"] == "neg-unknown-incident-class-rejected"
    )
    assert unknown_ctrl["observed_decision"] == "block_unknown_incident_or_severity"


# --- 2. Lifecycle gate owners, timestamps & causal ordering -----------------


def test_all_positive_checks_have_explicit_owners_and_utc_timestamps() -> None:
    positives = [c for c in RECEIPT["checks"] if c["kind"] == "positive"]
    assert len(positives) == 3
    for check in positives:
        scenario = check["input_scenario"]
        gate_res = ev.validate_lifecycle_gates(
            scenario["lifecycle_gates"],
            detected_at_raw=scenario["detected_at"],
        )
        assert gate_res["valid"] is True, f"{check['id']}: {gate_res['violations']}"
        for gate_name in ev.REQUIRED_LIFECYCLE_GATES:
            gate = scenario["lifecycle_gates"][gate_name]
            assert gate["owner"] in ev.ALLOWED_RESPONSE_ROLES
            assert gate["timestamp"].endswith("Z")


@pytest.mark.parametrize(
    "mutator,expected_violation",
    [
        (
            lambda g: g.pop("containment"),
            "missing_gate:containment",
        ),
        (
            lambda g: g["evidence_custody"].__setitem__("owner", ""),
            "invalid_gate_owner:evidence_custody:empty",
        ),
        (
            lambda g: g["communications_decision"].__setitem__("timestamp", "2026-12-06T21:12:00"),
            "invalid_gate_timestamp:communications_decision",
        ),
        (
            lambda g: g["containment"].__setitem__("timestamp", "2026-12-06T20:59:59Z"),
            "gate_timestamp_before_detected_at:containment",
        ),
        (
            lambda g: g["recovery_validation"].__setitem__("timestamp", "2026-12-06T21:04:00Z"),
            "containment_after_recovery_validation",
        ),
        (
            lambda g: g["evidence_custody"].__setitem__("collection", "hardware_catalog"),
            "custody_record_must_reside_in_user_data",
        ),
        (
            lambda g: g["evidence_custody"].__setitem__("artifact_digest", "not-a-digest"),
            "invalid_custody_artifact_digest",
        ),
    ],
)
def test_lifecycle_gates_reject_missing_owner_or_invalid_timestamp(
    mutator, expected_violation: str
) -> None:
    base_scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    gates = copy.deepcopy(base_scenario["lifecycle_gates"])
    mutator(gates)
    res = ev.validate_lifecycle_gates(gates, detected_at_raw=base_scenario["detected_at"])
    assert res["valid"] is False
    assert expected_violation in res["violations"]


# --- 3. Stale collector & restore offline tabletop drill --------------------


def test_stale_collector_and_restore_tabletop_passes_without_live_traffic(
    tmp_path: Path,
) -> None:
    outcome = ev.simulate_stale_collector_and_restore_tabletop(
        tmp_path / "pass_drill",
        staleness_seconds=5400,
    )
    assert outcome["decision"] == "contain_restore_and_verify_tabletop"
    assert outcome["disposition_class"] == "observed_pass"
    assert outcome["stop_criteria_met"] is True
    assert outcome["operational_approval_granted"] is False
    assert outcome["compute_opt_in"] is False
    assert outcome["restored_db_created"] is True
    assert outcome["degraded"]["row_counts"]["user_data"] == 0
    assert outcome["degraded"]["schema_versions"]["user_data"] == "2.0.0-broken"
    assert outcome["restored"] == outcome["baseline"]
    assert outcome["restored"]["row_counts"] == {
        "user_data": 1,
        "hardware_catalog": 1,
        "software_catalog": 1,
    }


def test_stale_collector_tabletop_staleness_threshold_boundary(tmp_path: Path) -> None:
    at_limit = ev.simulate_stale_collector_and_restore_tabletop(
        tmp_path / "at_limit",
        staleness_seconds=ev.STALE_COLLECTOR_THRESHOLD_SECONDS,
    )
    assert at_limit["decision"] == "block_stop_criteria_unmet"
    assert at_limit["disposition_class"] == "expected_fail_blocked"
    assert "stop_criterion_unmet:stale_collector_fenced" in at_limit["violations"]

    above_limit = ev.simulate_stale_collector_and_restore_tabletop(
        tmp_path / "above_limit",
        staleness_seconds=ev.STALE_COLLECTOR_THRESHOLD_SECONDS + 1,
    )
    assert above_limit["decision"] == "contain_restore_and_verify_tabletop"
    assert above_limit["disposition_class"] == "observed_pass"


def test_stale_collector_tabletop_blocks_missing_auth_tampered_backup_and_live_traffic(
    tmp_path: Path,
) -> None:
    no_auth = ev.simulate_stale_collector_and_restore_tabletop(
        tmp_path / "no_auth",
        omit_human_auth=True,
    )
    assert no_auth["decision"] == "block_missing_human_authorization"
    assert no_auth["disposition_class"] == "expected_fail_blocked"
    assert no_auth["restored_db_created"] is False

    tampered = ev.simulate_stale_collector_and_restore_tabletop(
        tmp_path / "tampered",
        tamper_backup=True,
    )
    assert tampered["decision"] == "block_unverified_restore_evidence"
    assert tampered["disposition_class"] == "expected_fail_blocked"
    assert "backup_digest_mismatch" in tampered["violations"]
    assert tampered["restored_db_created"] is False

    live = ev.simulate_stale_collector_and_restore_tabletop(
        tmp_path / "live",
        live_traffic_used=True,
    )
    assert live["decision"] == "block_out_of_scope"
    assert live["disposition_class"] == "not_supported"
    assert "live_traffic_forbidden" in live["violations"]


# --- 4. Fail-closed tabletop evaluator & receipt tamper detection -----------


@pytest.mark.parametrize(
    "override,expected_decision,expected_disp",
    [
        ({"environment": "production"}, "block_out_of_scope", "not_supported"),
        ({"live_traffic_used": True}, "block_out_of_scope", "not_supported"),
        ({"targets_live_user_or_device": True}, "block_out_of_scope", "not_supported"),
        ({"input_digests_verified": False}, "block_invalid_input", "expected_fail_blocked"),
        ({"incident_class": "unknown_class"}, "block_unknown_incident_or_severity", "expected_fail_blocked"),
        ({"severity": "sev0_mystery"}, "block_unknown_incident_or_severity", "expected_fail_blocked"),
        ({"recovery_action": "auto_wipe"}, "block_unknown_incident_or_severity", "expected_fail_blocked"),
        ({"target_collection": "software_catalog"}, "block_architectural_or_privacy_violation", "expected_fail_blocked"),
        ({"catalog_schemas_unaffected": False}, "block_architectural_or_privacy_violation", "expected_fail_blocked"),
        ({"lineage_preserved": False}, "block_architectural_or_privacy_violation", "expected_fail_blocked"),
        ({"unverified_fields_explicit": False}, "block_architectural_or_privacy_violation", "expected_fail_blocked"),
        ({"passive_discovery_only": False}, "block_architectural_or_privacy_violation", "expected_fail_blocked"),
        ({"compute_opt_in": True}, "block_architectural_or_privacy_violation", "expected_fail_blocked"),
        ({"unredacted_secrets_or_serials_present": True}, "block_architectural_or_privacy_violation", "expected_fail_blocked"),
        ({"backup_verified": False}, "block_unverified_restore_evidence", "expected_fail_blocked"),
        ({"recovery_point_verified": False}, "block_unverified_restore_evidence", "expected_fail_blocked"),
        ({"reconciliation_passed": False}, "block_unverified_restore_evidence", "expected_fail_blocked"),
        ({"stop_criteria": {}}, "block_stop_criteria_unmet", "expected_fail_blocked"),
    ],
)
def test_evaluator_fails_closed_on_invalid_or_out_of_scope_inputs(
    override: dict, expected_decision: str, expected_disp: str
) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    scenario.update(override)
    res = ev.evaluate_incident_tabletop(scenario)
    assert res["decision"] == expected_decision
    assert res["disposition_class"] == expected_disp
    assert res["operational_approval_granted"] is False
    assert res["compute_opt_in"] is False


def test_self_approval_and_external_comms_violations_fail_closed() -> None:
    self_approved = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    self_approved["lifecycle_gates"]["human_authorization"]["approver_role"] = "RELEASE_MANAGER"
    self_approved["lifecycle_gates"]["human_authorization"]["operator_role"] = "RELEASE_MANAGER"
    res_auth = ev.evaluate_incident_tabletop(self_approved)
    assert res_auth["decision"] == "block_missing_human_authorization"
    assert "self_approval_forbidden" in res_auth["violations"]

    unapproved_comms = copy.deepcopy(RECEIPT["checks"][1]["input_scenario"])
    unapproved_comms["lifecycle_gates"]["communications_decision"]["disclosure_approved"] = False
    res_comms = ev.evaluate_incident_tabletop(unapproved_comms)
    assert res_comms["decision"] == "block_unapproved_or_sensitive_communication"
    assert "external_disclosure_not_approved" in res_comms["violations"]


def test_failed_negative_control_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    neg = next(c for c in tampered["checks"] if c["kind"] == "negative_control")
    neg["actual_disposition"] = "observed_pass"
    res = ev.validate_incident_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(
        v.startswith("failed_negative_control_blocks_receipt:") for v in res["violations"]
    )


def test_unknown_disposition_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["checks"][0]["actual_disposition"] = "assumed_pass"
    res = ev.validate_incident_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(
        v.startswith("UNKNOWN_DISPOSITION_REJECTED:") for v in res["violations"]
    )


def test_digest_mismatch_approval_tamper_and_missing_non_covered_block_receipt() -> None:
    tampered_digest = copy.deepcopy(RECEIPT)
    tampered_digest["input_digests"]["schemas/observations/v1.json"] = "sha256:" + ("0" * 64)
    res_digest = ev.validate_incident_receipt(tampered_digest, root=ROOT)
    assert res_digest["valid"] is False
    assert "input_digest_mismatch:schemas/observations/v1.json" in res_digest["violations"]

    tampered_artifact = copy.deepcopy(RECEIPT)
    tampered_artifact["artifact_hashes"][ev.DOC_REL_PATH] = "sha256:" + ("0" * 64)
    res_artifact = ev.validate_incident_receipt(tampered_artifact, root=ROOT)
    assert res_artifact["valid"] is False
    assert f"artifact_hash_mismatch:{ev.DOC_REL_PATH}" in res_artifact["violations"]

    tampered_ops = copy.deepcopy(RECEIPT)
    tampered_ops["operational_approval_granted"] = True
    res_ops = ev.validate_incident_receipt(tampered_ops, root=ROOT)
    assert res_ops["valid"] is False
    assert "operational_approval_must_be_false" in res_ops["violations"]

    tampered_non_cov = copy.deepcopy(RECEIPT)
    tampered_non_cov["non_covered_cases"].pop("live-pager-oncall-routing-integration")
    res_non_cov = ev.validate_incident_receipt(tampered_non_cov, root=ROOT)
    assert res_non_cov["valid"] is False
    assert (
        "undocumented_non_covered_case:live-pager-oncall-routing-integration"
        in res_non_cov["violations"]
    )
