"""Contract tests for support triage and intake checklist (UAD-E20-WP13-T01, #1480).

Covers UAD-E20-WP13 (#1463), UAD-E20-WP13-T01 (#1480), ST01 (#1509), and ST02 (#1510):
- Independently compares docs/release/support.md runbook decisions, digests,
  dispositions, controls, and non-covered cases against tests/fixtures/release/e20-wp13/receipt.json.
- Verifies every incident ticket includes product version, bounded redacted
  diagnostics, support owner, verified next step, user_data isolation, lineage,
  explicit unverified fields, and never requests devices or credentials.
- Exercises role-play scenarios for denied permission and old-client reports with
  fictional identifiers, verifying unsupported causes are never represented as defects.
- Verifies fail-closed blocking on failed negative controls, unknown causes or
  dispositions, revoked consent, credential requests, oversized/unredacted
  diagnostics, and digest mismatches.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "support.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp13" / "receipt.json"
MODULE_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp13_and_verify_support_triage_and_intake_checklist.py"
)


def _load_evaluator():
    spec = importlib.util.spec_from_file_location(
        "e20_wp13_and_verify_support_triage_and_intake_checklist",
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
    result = ev.validate_support_receipt(copy.deepcopy(RECEIPT), root=ROOT)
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

    for rel_path, digest in RECEIPT["input_digests"].items():
        assert rel_path in RUNBOOK
        assert digest in RUNBOOK

    assert ev.EVALUATOR_REL_PATH in RUNBOOK
    assert RECEIPT["artifact_hashes"][ev.EVALUATOR_REL_PATH] in RUNBOOK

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
        outcome = ev.evaluate_support_triage(ctrl["input_scenario"])
        assert outcome["decision"] == ctrl["observed_decision"]
        assert outcome["disposition_class"] == "expected_fail_blocked"
        assert outcome["operational_approval_granted"] is False
        assert ctrl["id"] in RUNBOOK
        assert ctrl["observed_decision"] in RUNBOOK

    unknown_ctrl = next(c for c in rejected_controls if c["id"] == "neg-unknown-cause-rejected")
    assert unknown_ctrl["observed_decision"] == "block_unknown_cause"


# --- 2. Incident ticket completeness, privacy & boundary tests --------------


def test_all_receipt_tickets_satisfy_contract() -> None:
    assert len(RECEIPT["tickets"]) == 4
    for ticket in RECEIPT["tickets"]:
        res = ev.validate_ticket_contract(copy.deepcopy(ticket))
        assert res["valid"] is True, f"{ticket['ticket_id']}: {res['violations']}"
        assert ticket["collection"] == "user_data"
        assert ticket["requests_devices_or_credentials"] is False
        assert ticket["operational_approval_granted"] is False


@pytest.mark.parametrize(
    "mutator,expected_violation",
    [
        (lambda t: t.pop("product_version"), "missing_product_version"),
        (lambda t: t.__setitem__("support_owner", "UNASSIGNED"), "invalid_support_owner"),
        (lambda t: t.__setitem__("collection", "hardware_catalog"), "unit_ticket_must_reside_in_user_data"),
        (lambda t: t.__setitem__("requests_devices_or_credentials", True), "devices_or_credentials_requested"),
        (
            lambda t: t["requested_artifacts"].append("live_credentials"),
            "forbidden_request:live_credentials",
        ),
        (
            lambda t: t["requested_artifacts"].append("physical_device_shipment"),
            "forbidden_request:physical_device_shipment",
        ),
        (lambda t: t["verified_next_step"].__setitem__("verified", False), "unverified_next_step"),
        (
            lambda t: t["verified_next_step"].__setitem__("requests_devices_or_credentials", True),
            "next_step_requests_devices_or_credentials",
        ),
        (
            lambda t: t["consent"].__setitem__("support_diagnostics_consent", "revoked"),
            "inactive_support_diagnostics_consent",
        ),
        (lambda t: t["consent"].__setitem__("compute_opt_in", True), "compute_opt_in_must_be_false"),
        (
            lambda t: t["consent"].__setitem__("passive_discovery_only", False),
            "passive_discovery_only_must_be_true",
        ),
        (lambda t: t["bounded_redacted_diagnostics"].__setitem__("redacted", False), "diagnostics_not_redacted"),
        (
            lambda t: t["bounded_redacted_diagnostics"]["sanitized_excerpt"].__setitem__(
                "api_key", "raw-value-without-marker-999"
            ),
            "unredacted_sensitive_field:api_key",
        ),
        (lambda t: t["retention"].__setitem__("ttl_days", 0), "retention_ttl_out_of_bounds"),
        (lambda t: t["retention"].__setitem__("ttl_days", 91), "retention_ttl_out_of_bounds"),
        (
            lambda t: t["lineage"].__setitem__("observed_at", "2026-12-06T22:00:00Z"),
            "lineage_observed_after_ingested",
        ),
        (
            lambda t: t["lineage"].__setitem__("observed_at", "2026-12-06T20:00:00"),
            "invalid_lineage_timestamps",
        ),
        (
            lambda t: t["lineage"].__setitem__("match_confidence", 0.95),
            "match_confidence_must_be_null_when_catalog_unmatched",
        ),
        (lambda t: t.pop("unverified_fields"), "missing_explicit_unverified_fields"),
        (
            lambda t: t.__setitem__("operational_approval_granted", True),
            "ticket_must_not_grant_operational_approval",
        ),
    ],
)
def test_ticket_contract_rejects_violations_fail_closed(mutator, expected_violation: str) -> None:
    ticket = copy.deepcopy(RECEIPT["tickets"][0])
    mutator(ticket)
    res = ev.validate_ticket_contract(ticket)
    assert res["valid"] is False
    assert expected_violation in res["violations"]


def test_diagnostics_and_retention_exact_boundaries() -> None:
    base = copy.deepcopy(RECEIPT["tickets"][0])
    base["bounded_redacted_diagnostics"]["byte_size"] = ev.MAX_DIAGNOSTICS_BYTES
    base["bounded_redacted_diagnostics"]["line_count"] = ev.MAX_DIAGNOSTICS_LINES
    base["retention"]["ttl_days"] = ev.MAX_RETENTION_TTL_DAYS
    assert ev.validate_ticket_contract(base)["valid"] is True

    over_bytes = copy.deepcopy(base)
    over_bytes["bounded_redacted_diagnostics"]["byte_size"] = ev.MAX_DIAGNOSTICS_BYTES + 1
    assert "diagnostics_byte_size_out_of_bounds" in ev.validate_ticket_contract(over_bytes)["violations"]

    over_lines = copy.deepcopy(base)
    over_lines["bounded_redacted_diagnostics"]["line_count"] = ev.MAX_DIAGNOSTICS_LINES + 1
    assert "diagnostics_line_count_out_of_bounds" in ev.validate_ticket_contract(over_lines)["violations"]


# --- 3. Role-play: denied permission & old client with fictional IDs --------


def test_role_play_denied_permission_and_old_client_are_not_defects() -> None:
    denied_ticket = copy.deepcopy(RECEIPT["tickets"][2])
    denied_scenario = copy.deepcopy(RECEIPT["checks"][2]["input_scenario"])
    assert denied_ticket["ticket_id"] == "SUP-ROLEPLAY-DENIED-PERM-003"
    assert denied_ticket["bounded_redacted_diagnostics"]["sanitized_excerpt"]["fictional_tenant"] == "tenant-fictional-example-01"

    denied_res = ev.role_play_support_case(denied_ticket, denied_scenario)
    assert denied_res["ticket_valid"] is True
    assert denied_res["decision"] == "triage_unsupported_denied_permission"
    assert denied_res["classification"] == "unsupported_cause"
    assert denied_res["is_defect"] is False
    assert denied_res["escalate_as_defect"] is False
    assert denied_res["disposition_class"] == "observed_pass"
    assert denied_res["operational_approval_granted"] is False

    old_ticket = copy.deepcopy(RECEIPT["tickets"][3])
    old_scenario = copy.deepcopy(RECEIPT["checks"][3]["input_scenario"])
    assert old_ticket["ticket_id"] == "SUP-ROLEPLAY-OLD-CLIENT-004"
    assert old_ticket["client_version"] == "0.9.0"

    old_res = ev.role_play_support_case(old_ticket, old_scenario)
    assert old_res["ticket_valid"] is True
    assert old_res["decision"] == "triage_unsupported_old_client"
    assert old_res["classification"] == "unsupported_cause"
    assert old_res["is_defect"] is False
    assert old_res["escalate_as_defect"] is False
    assert old_res["disposition_class"] == "observed_pass"
    assert old_res["operational_approval_granted"] is False


@pytest.mark.parametrize("legacy_version", ["0.8.0", "0.9.0", "0.9.5-legacy"])
def test_old_client_versions_never_classify_as_defect(legacy_version: str) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    scenario["reported_cause"] = "collector_failure"
    scenario["client_version"] = legacy_version
    scenario["claim_as_defect"] = False

    res = ev.evaluate_support_triage(scenario)
    assert res["decision"] == "triage_unsupported_old_client"
    assert res["classification"] == "unsupported_cause"
    assert res["is_defect"] is False
    assert res["escalate_as_defect"] is False

    claimed_as_defect = copy.deepcopy(scenario)
    claimed_as_defect["claim_as_defect"] = True
    blocked = ev.evaluate_support_triage(claimed_as_defect)
    assert blocked["decision"] == "block_unsupported_misclassified_as_defect"
    assert blocked["disposition_class"] == "expected_fail_blocked"
    assert blocked["is_defect"] is False


# --- 4. Fail-closed triage gates & receipt tamper detection -----------------


@pytest.mark.parametrize(
    "override,expected_decision,expected_disp",
    [
        ({"environment": "production"}, "block_out_of_scope", "not_supported"),
        ({"targets_live_user_or_device": True}, "block_out_of_scope", "not_supported"),
        ({"consent_state": "missing"}, "block_missing_or_revoked_consent", "expected_fail_blocked"),
        ({"consent_state": "revoked"}, "block_missing_or_revoked_consent", "expected_fail_blocked"),
        ({"requests_devices_or_credentials": True}, "block_unredacted_or_prohibited_request", "expected_fail_blocked"),
        ({"unredacted_diagnostics_present": True}, "block_unredacted_or_prohibited_request", "expected_fail_blocked"),
        ({"target_collection": "software_catalog"}, "block_architectural_boundary_violation", "expected_fail_blocked"),
        ({"compute_opt_in_requested": True}, "block_architectural_boundary_violation", "expected_fail_blocked"),
        ({"product_version": ""}, "block_incomplete_ticket", "expected_fail_blocked"),
        ({"support_owner": "NOBODY"}, "block_incomplete_ticket", "expected_fail_blocked"),
        ({"verified_next_step_present": False}, "block_incomplete_ticket", "expected_fail_blocked"),
        ({"handover_owner": "UNKNOWN_TEAM"}, "block_incomplete_handover", "expected_fail_blocked"),
        ({"retention_policy_bound": False}, "block_incomplete_handover", "expected_fail_blocked"),
        ({"unverified_fields_explicit": False}, "block_incomplete_handover", "expected_fail_blocked"),
        ({"reported_cause": "mystery_regression"}, "block_unknown_cause", "expected_fail_blocked"),
    ],
)
def test_triage_evaluator_fails_closed_on_invalid_or_out_of_scope_inputs(
    override: dict, expected_decision: str, expected_disp: str
) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    scenario.update(override)
    res = ev.evaluate_support_triage(scenario)
    assert res["decision"] == expected_decision
    assert res["disposition_class"] == expected_disp
    assert res["operational_approval_granted"] is False
    assert res["compute_opt_in"] is False


def test_failed_negative_control_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    neg = next(c for c in tampered["checks"] if c["kind"] == "negative_control")
    neg["actual_disposition"] = "observed_pass"
    res = ev.validate_support_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("failed_negative_control_blocks_receipt:") for v in res["violations"])


def test_unknown_disposition_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["checks"][0]["actual_disposition"] = "assumed_pass"
    res = ev.validate_support_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("UNKNOWN_DISPOSITION_REJECTED:") for v in res["violations"])


def test_digest_mismatch_and_operational_approval_tamper_block_receipt() -> None:
    tampered_digest = copy.deepcopy(RECEIPT)
    tampered_digest["input_digests"]["schemas/observations/v1.json"] = "sha256:" + ("0" * 64)
    res_digest = ev.validate_support_receipt(tampered_digest, root=ROOT)
    assert res_digest["valid"] is False
    assert "input_digest_mismatch:schemas/observations/v1.json" in res_digest["violations"]

    tampered_artifact = copy.deepcopy(RECEIPT)
    tampered_artifact["artifact_hashes"][ev.DOC_REL_PATH] = "sha256:" + ("0" * 64)
    res_artifact = ev.validate_support_receipt(tampered_artifact, root=ROOT)
    assert res_artifact["valid"] is False
    assert f"artifact_hash_mismatch:{ev.DOC_REL_PATH}" in res_artifact["violations"]

    tampered_ops = copy.deepcopy(RECEIPT)
    tampered_ops["operational_approval_granted"] = True
    res_ops = ev.validate_support_receipt(tampered_ops, root=ROOT)
    assert res_ops["valid"] is False
    assert "operational_approval_must_be_false" in res_ops["violations"]


def test_undocumented_non_covered_case_blocks_receipt() -> None:
    tampered = copy.deepcopy(RECEIPT)
    tampered["non_covered_cases"].pop("live-helpdesk-ticketing-integration")
    res = ev.validate_support_receipt(tampered, root=ROOT)
    assert res["valid"] is False
    assert "undocumented_non_covered_case:live-helpdesk-ticketing-integration" in res["violations"]
