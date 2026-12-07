"""Contract tests for platform expansion evidence template (UAD-E20-WP18-T01, #1521).

Covers UAD-E20-WP18 (#1516), UAD-E20-WP18-T01 (#1521), ST01 (#1529), and ST02 (#1530):
- Independently compares docs/release/platform-expansion.md runbook decisions,
  digests, dispositions, controls, and non-covered cases against
  tests/fixtures/release/e20-wp18/receipt.json, including unknown/rejected cases.
- Verifies candidate decision structure contains permission, deployment packaging,
  unsupported cases, device privacy (user_data isolation, passive discovery), and
  a verified local acceptance method without granting operational approval.
- Compares a supported and an unsupported fictional platform proposal and
  verifies unverified capabilities are never promoted.
- Verifies fail-closed blocking on failed negative controls, inferred parity
  claims, unknown dispositions, missing non_covered_cases, and digest mismatches.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "platform-expansion.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp18" / "receipt.json"
MODULE_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp18_and_verify_platform_expansion_evidence_template.py"
)


def _load_evaluator():
    spec = importlib.util.spec_from_file_location(
        "e20_wp18_and_verify_platform_expansion_evidence_template",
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
    result = ev.validate_platform_expansion_receipt(copy.deepcopy(RECEIPT), root=ROOT)
    assert result["valid"] is True, result["violations"]
    assert result["operational_approval_granted"] is False
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["core_acceptance_required"] is True
    assert RECEIPT["core_acceptance_verified"] is True
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True
    assert RECEIPT["inferred_parity_allowed"] is False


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
        outcome = ev.evaluate_platform_proposal(ctrl["input_scenario"])
        assert outcome["decision"] == ctrl["observed_decision"]
        assert outcome["disposition_class"] == "expected_fail_blocked"
        assert outcome["operational_approval_granted"] is False
        assert ctrl["id"] in RUNBOOK
        assert ctrl["observed_decision"] in RUNBOOK

    unknown_ctrl = next(
        c for c in rejected_controls if c["id"] == "neg-unknown-platform-or-disposition-rejected"
    )
    assert unknown_ctrl["observed_decision"] == "block_unknown_or_unrecognized_claim"


# --- 2. Candidate decision completeness, privacy & boundary tests -----------


def test_candidate_decision_contains_all_required_sections() -> None:
    cand = copy.deepcopy(RECEIPT["candidate_decision"])
    res = ev.validate_candidate_decision(cand, expect_supported=True)
    assert res["valid"] is True, res["violations"]
    for section in ev.REQUIRED_CANDIDATE_SECTIONS:
        assert section in cand
    assert cand["device_privacy"]["target_collection"] == "user_data"
    assert cand["device_privacy"]["passive_discovery_only"] is True
    assert cand["device_privacy"]["compute_opt_in"] is False
    assert cand["local_acceptance_method"]["verified"] is True
    assert cand["operational_approval_granted"] is False


@pytest.mark.parametrize(
    "mutator,expected_violation",
    [
        (lambda c: c.pop("permission"), "missing_section:permission"),
        (lambda c: c.pop("deployment_packaging"), "missing_section:deployment_packaging"),
        (lambda c: c.pop("unsupported_cases"), "missing_section:unsupported_cases"),
        (lambda c: c.pop("device_privacy"), "missing_section:device_privacy"),
        (lambda c: c.pop("local_acceptance_method"), "missing_section:local_acceptance_method"),
        (lambda c: c.__setitem__("owner", "UNASSIGNED"), "invalid_owner"),
        (
            lambda c: c.__setitem__("post_core_acceptance", False),
            "core_acceptance_required_before_expansion",
        ),
        (
            lambda c: c.__setitem__("operational_approval_granted", True),
            "operational_approval_must_not_be_granted",
        ),
        (
            lambda c: c["permission"].__setitem__("inferred_parity_claimed", True),
            "inferred_parity_claimed_forbidden",
        ),
        (
            lambda c: c["permission"].__setitem__("privilege_escalation_allowed", True),
            "privilege_escalation_forbidden",
        ),
        (
            lambda c: c["permission"]["authorized_native_capabilities"][0].__setitem__(
                "verified", False
            ),
            "unverified_capability_in_authorized_list:native_os_release_read",
        ),
        (
            lambda c: c["permission"]["authorized_native_capabilities"][0].__setitem__(
                "support_state", "assumed_parity"
            ),
            "invalid_support_state:native_os_release_read",
        ),
        (
            lambda c: c["deployment_packaging"].__setitem__("signed", False),
            "deployment_package_must_be_signed",
        ),
        (
            lambda c: c["deployment_packaging"].__setitem__("compute_opt_in_bundled", True),
            "packaging_must_not_bundle_compute_opt_in",
        ),
        (
            lambda c: c.__setitem__("unsupported_cases", []),
            "unsupported_cases_must_be_explicitly_listed",
        ),
        (
            lambda c: c["unverified_capabilities"][0].__setitem__("promoted", True),
            "unverified_capability_promoted:hardware_gpu_thermal_telemetry_probe",
        ),
        (
            lambda c: c["unverified_capabilities"][0].__setitem__("status", "fully_supported"),
            "unverified_capability_must_stay_not_yet_verified:hardware_gpu_thermal_telemetry_probe",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("target_collection", "hardware_catalog"),
            "unit_records_must_reside_in_user_data",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("compute_opt_in", True),
            "compute_opt_in_must_be_false",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("passive_discovery_only", False),
            "passive_discovery_only_must_be_true",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("raw_serial_export_allowed", True),
            "raw_serial_export_forbidden",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("retention_ttl_days", 0),
            "retention_ttl_out_of_bounds",
        ),
        (
            lambda c: c["device_privacy"].__setitem__("retention_ttl_days", 91),
            "retention_ttl_out_of_bounds",
        ),
        (
            lambda c: c["local_acceptance_method"].__setitem__("verified", False),
            "local_acceptance_method_not_verified",
        ),
        (
            lambda c: c["lineage"].__setitem__("observed_at", "2026-12-06T23:00:00Z"),
            "lineage_observed_after_ingested",
        ),
        (
            lambda c: c["lineage"].__setitem__("match_confidence", 0.99),
            "match_confidence_must_be_null_when_catalog_unmatched",
        ),
    ],
)
def test_candidate_decision_rejects_missing_or_invalid_fields(
    mutator, expected_violation: str
) -> None:
    cand = copy.deepcopy(RECEIPT["candidate_decision"])
    mutator(cand)
    res = ev.validate_candidate_decision(cand, expect_supported=True)
    assert res["valid"] is False
    assert expected_violation in res["violations"]


# --- 3. Supported vs. unsupported fictional proposal comparison -------------


def test_compare_supported_and_unsupported_fictional_proposals() -> None:
    by_id = {p["proposal_id"]: copy.deepcopy(p) for p in RECEIPT["proposals"]}
    supported = by_id["PROP-SYNTH-SUPPORTED-001"]
    unsupported = by_id["PROP-SYNTH-UNSUPPORTED-002"]

    comparison = ev.compare_platform_proposals(supported, unsupported)
    assert comparison["valid"] is True, comparison["violations"]
    assert comparison["decision"] == "supported_vs_unsupported_proposals_verified"
    assert comparison["disposition_class"] == "observed_pass"
    assert comparison["supported_eval"]["supported"] is True
    assert comparison["supported_eval"]["disposition_class"] == "observed_pass"
    assert comparison["unsupported_eval"]["supported"] is False
    assert comparison["unsupported_eval"]["disposition_class"] == "not_supported"
    assert comparison["unverified_capabilities_promoted"] is False
    assert comparison["operational_approval_granted"] is False


def test_promoting_unverified_capability_in_proposal_comparison_fails_closed() -> None:
    by_id = {p["proposal_id"]: copy.deepcopy(p) for p in RECEIPT["proposals"]}
    supported = by_id["PROP-SYNTH-SUPPORTED-001"]
    unsupported = by_id["PROP-SYNTH-UNSUPPORTED-002"]

    # Attempt to promote an unverified capability into authorized_native_capabilities
    unverified_id = supported["unverified_capabilities"][0]["capability_id"]
    supported["permission"]["authorized_native_capabilities"].append(
        {
            "capability_id": unverified_id,
            "native_api": "unverified_probe_api",
            "support_state": "fully_supported",
            "verified": True,
            "evidence_ref": "tests/fixtures/observations/dual-source.json",
        }
    )

    comparison = ev.compare_platform_proposals(supported, unsupported)
    assert comparison["valid"] is False
    assert comparison["disposition_class"] == "expected_fail_blocked"
    assert comparison["supported_eval"]["decision"] == "block_unverified_capability_promotion"
    assert comparison["operational_approval_granted"] is False


def test_unsupported_proposal_claiming_supported_fails_closed() -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    scenario["platform_status"] = "unsupported_platform"
    scenario["claimed_as_supported"] = True
    outcome = ev.evaluate_platform_proposal(scenario)
    assert outcome["decision"] == "block_unsupported_platform_claimed_supported"
    assert outcome["disposition_class"] == "expected_fail_blocked"
    assert outcome["supported"] is False
    assert outcome["operational_approval_granted"] is False


# --- 4. Fail-closed receipt & evaluator boundary tests ----------------------


def test_failed_negative_control_blocks_receipt() -> None:
    bad_receipt = copy.deepcopy(RECEIPT)
    neg_idx = next(
        i for i, c in enumerate(bad_receipt["checks"]) if c["kind"] == "negative_control"
    )
    bad_receipt["checks"][neg_idx]["expected_disposition"] = "observed_pass"
    bad_receipt["checks"][neg_idx]["actual_disposition"] = "observed_pass"

    res = ev.validate_platform_expansion_receipt(bad_receipt, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("failed_negative_control_blocks_receipt:") for v in res["violations"])


def test_unknown_disposition_and_not_run_never_count_as_pass() -> None:
    bad_receipt = copy.deepcopy(RECEIPT)
    bad_receipt["checks"][0]["actual_disposition"] = "assumed_pass"
    res = ev.validate_platform_expansion_receipt(bad_receipt, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith("UNKNOWN_DISPOSITION_REJECTED:") for v in res["violations"])

    not_run_receipt = copy.deepcopy(RECEIPT)
    not_run_receipt["checks"][0]["actual_disposition"] = "not_run"
    res_not_run = ev.validate_platform_expansion_receipt(not_run_receipt, root=ROOT)
    assert res_not_run["valid"] is False
    assert any(v.startswith("disposition_mismatch:") for v in res_not_run["violations"])


def test_digest_mismatch_and_missing_non_covered_case_block_receipt() -> None:
    bad_input = copy.deepcopy(RECEIPT)
    bad_input["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "0" * 64
    res_input = ev.validate_platform_expansion_receipt(bad_input, root=ROOT)
    assert res_input["valid"] is False
    assert "input_digest_mismatch:schemas/observations/v1.json" in res_input["violations"]

    bad_art = copy.deepcopy(RECEIPT)
    bad_art["artifact_hashes"][ev.DOC_REL_PATH] = "sha256:" + "0" * 64
    res_art = ev.validate_platform_expansion_receipt(bad_art, root=ROOT)
    assert res_art["valid"] is False
    assert f"artifact_hash_mismatch:{ev.DOC_REL_PATH}" in res_art["violations"]

    bad_noncov = copy.deepcopy(RECEIPT)
    bad_noncov["non_covered_cases"].pop("noncov-physical-mdm-lab-enrollment")
    res_noncov = ev.validate_platform_expansion_receipt(bad_noncov, root=ROOT)
    assert res_noncov["valid"] is False
    assert "undocumented_non_covered_case:noncov-physical-mdm-lab-enrollment" in res_noncov["violations"]


def test_live_user_or_production_environment_rejected_fail_closed() -> None:
    prod_scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    prod_scenario["environment"] = "production"
    res_prod = ev.evaluate_platform_proposal(prod_scenario)
    assert res_prod["decision"] == "block_out_of_scope"
    assert res_prod["disposition_class"] == "not_supported"
    assert res_prod["operational_approval_granted"] is False

    live_scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    live_scenario["targets_live_user_or_device"] = True
    res_live = ev.evaluate_platform_proposal(live_scenario)
    assert res_live["decision"] == "block_out_of_scope"
    assert res_live["disposition_class"] == "not_supported"
    assert res_live["operational_approval_granted"] is False


def test_evaluate_platform_proposal_non_dict_input_fails_closed() -> None:
    res = ev.evaluate_platform_proposal("invalid-input")  # type: ignore[arg-type]
    assert res["decision"] == "block_incomplete_candidate_decision"
    assert res["disposition_class"] == "expected_fail_blocked"
    assert res["operational_approval_granted"] is False
