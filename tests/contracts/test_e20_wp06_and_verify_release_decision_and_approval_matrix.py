"""Contract tests for production readiness decision record & approval matrix (UAD-E20-WP06-T01, #1473).

Covers UAD-E20-WP06 (#1456), UAD-E20-WP06-T01 (#1473), ST01 (#1495), and ST02 (#1496):
- Builds deterministic immutable synthetic candidate bundle & OCI-style image digests
  and verifies exact SHA-256 digests against tests/fixtures/release/e20-wp06/receipt.json.
- Verifies upstream UAD-E20-WP05-T01, UAD-E14-WP16-T01 (disposable restore drill),
  and UAD-E16-WP21-T01 (defensive security tests) offline.
- Verifies missing-evidence negative controls keep promotion blocked.
- Rehearses rollback and multi-role incident ownership in a disposable environment.
- Verifies fail-closed approval matrix rules (missing operational/privacy/provenance/
  review/release_owner sign-offs, self-approval, AI-only sign-off, digest mismatch).
- Independently compares docs/release/production-readiness.md against receipt.json,
  including unknown, unsupported, rejected, and deferred cases.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "release" / "production-readiness.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp06" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp06_and_verify_release_decision_and_approval_matrix.py"
)


def _load_module(module_name: str, path: Path) -> Any:
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_module(
    "e20_wp06_and_verify_release_decision_and_approval_matrix",
    EVAL_PATH,
)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")


def _synthetic_distinct_approvals() -> dict[str, dict[str, Any]]:
    """Build synthetic in-memory test-only 6A approvals bound to exact digests."""
    dr = RECEIPT["decision_record"]
    role_map = {
        "operational": ("SRE_ENGINEER", "synthetic-approver-sre-01"),
        "privacy": ("PRIVACY_ENGINEER", "synthetic-approver-privacy-01"),
        "provenance": ("SECURITY_ENGINEER", "synthetic-approver-sec-01"),
        "review": ("TECHNICAL_REVIEWER", "synthetic-approver-arch-01"),
        "release_owner": ("RELEASE_MANAGER", "synthetic-approver-rm-01"),
    }
    return {
        pillar: {
            "approved": True,
            "advisory_ai_only": False,
            "author_id": "synthetic-author-01",
            "approver_id": approver_id,
            "owner_role": role,
            "artifact_digest": dr["artifact_digest"],
            "image_digests": copy.deepcopy(dr["image_digests"]),
            "schema_version": dr["schema_version"],
        }
        for pillar, (role, approver_id) in role_map.items()
    }


# --- 1. Reproducible artifact, image digests, & full receipt verification ---


def test_candidate_artifact_and_image_digests_reproducible_and_receipt_valid() -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network allowed")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess allowed")
        ),
    ):
        build_a = ev.build_production_candidate_artifact()
        build_b = ev.build_production_candidate_artifact()
        assert build_a["artifact_bytes"] == build_b["artifact_bytes"]
        assert build_a["artifact_digest"] == build_b["artifact_digest"]

        dr = RECEIPT["decision_record"]
        assert build_a["artifact_digest"] == dr["artifact_digest"]
        assert build_a["image_digests"] == dr["image_digests"]
        assert build_a["component_digests"] == dr["component_digests"]

        result = ev.evaluate_production_readiness_receipt(
            copy.deepcopy(RECEIPT),
            root=ROOT,
            artifact_bytes=build_a["artifact_bytes"],
        )
    assert result["valid"] is True, result["violations"]
    assert result["decision"] == "verified_no_operational_approval"
    assert result["operational_approval_granted"] is False
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_production_readiness_verified_no_operational_approval"
    )


def test_upstream_dependencies_pass_offline_including_restore_drill() -> None:
    with unittest.mock.patch.object(
        socket, "create_connection", side_effect=AssertionError("no network allowed")
    ):
        deps = ev.verify_upstream_dependencies(root=ROOT)
    assert deps["e20_wp05_passed"] is True
    assert deps["e14_wp16_passed"] is True
    assert deps["e16_wp21_passed"] is True

    drill = deps["restore_drill"]
    rest = RECEIPT["decision_record"]["validated_restoration"]
    assert drill["backup_digest"] == rest["backup_digest"]
    assert drill["promotable_in_disposable_env"] is True
    assert drill["corrupt_archive_blocked"] is True
    assert drill["missing_migration_blocked"] is True


# --- 2. Promotion gate & missing-evidence / sign-off negative controls ------


def test_committed_receipt_blocks_production_promotion_without_human_signoff() -> None:
    gate = ev.evaluate_production_promotion_gate(copy.deepcopy(RECEIPT), root=ROOT)
    assert gate["promotion_allowed"] is False
    assert gate["decision"] == "block"
    assert gate["operational_approval_granted"] is False
    for pillar in ev.REQUIRED_SIGNOFF_PILLARS:
        assert f"missing_human_signoff:{pillar}" in gate["violations"]
    assert "operational_approval_not_granted" in gate["violations"]


def test_in_memory_distinct_approvals_satisfy_gate_only_with_valid_evidence() -> None:
    approvals = _synthetic_distinct_approvals()
    art = ev.build_production_candidate_artifact()
    gate = ev.evaluate_production_promotion_gate(
        copy.deepcopy(RECEIPT),
        approvals=approvals,
        root=ROOT,
        artifact_bytes=art["artifact_bytes"],
    )
    assert gate["promotion_allowed"] is True, gate["violations"]
    assert gate["decision"] == "promote"


@pytest.mark.parametrize("omitted_pillar", ev.REQUIRED_SIGNOFF_PILLARS)
def test_omitting_any_signoff_pillar_blocks_promotion(omitted_pillar: str) -> None:
    approvals = _synthetic_distinct_approvals()
    del approvals[omitted_pillar]
    gate = ev.evaluate_production_promotion_gate(
        copy.deepcopy(RECEIPT), approvals=approvals, root=ROOT
    )
    assert gate["promotion_allowed"] is False
    assert gate["decision"] == "block"
    assert f"missing_human_signoff:{omitted_pillar}" in gate["violations"]


def test_self_approval_ai_only_and_digest_mismatch_signoffs_block_promotion() -> None:
    approvals = _synthetic_distinct_approvals()
    approvals["operational"]["approver_id"] = approvals["operational"]["author_id"]
    approvals["privacy"]["advisory_ai_only"] = True
    approvals["provenance"]["artifact_digest"] = "sha256:" + ("a" * 64)
    approvals["review"]["image_digests"]["api"] = "sha256:" + ("b" * 64)
    approvals["release_owner"]["schema_version"] = "1.0.0"

    gate = ev.evaluate_production_promotion_gate(
        copy.deepcopy(RECEIPT), approvals=approvals, root=ROOT
    )
    assert gate["promotion_allowed"] is False
    assert "self_or_anonymous_approval_rejected:operational" in gate["violations"]
    assert "advisory_ai_signoff_rejected:privacy" in gate["violations"]
    assert "signoff_artifact_digest_mismatch:provenance" in gate["violations"]
    assert "signoff_image_digests_mismatch:review" in gate["violations"]
    assert "signoff_schema_version_mismatch:release_owner" in gate["violations"]


def test_missing_evidence_negative_controls_keep_promotion_blocked() -> None:
    approvals = _synthetic_distinct_approvals()

    # Missing validated restoration
    no_restore = copy.deepcopy(RECEIPT)
    no_restore["decision_record"]["validated_restoration"]["promotable_in_disposable_env"] = False
    no_restore["decision_record"]["validated_restoration"]["tombstones_reconciled"] = False
    res_restore = ev.evaluate_production_promotion_gate(no_restore, approvals=approvals, root=ROOT)
    assert res_restore["promotion_allowed"] is False
    assert "restoration_not_validated" in res_restore["violations"]
    assert "restoration_tombstones_not_reconciled" in res_restore["violations"]

    # Missing schema version & documented stop & limitations
    missing_meta = copy.deepcopy(RECEIPT)
    missing_meta["decision_record"]["schema_version"] = ""
    missing_meta["decision_record"]["three_schema_versions"] = {}
    missing_meta["decision_record"]["documented_stop"] = {}
    missing_meta["decision_record"]["known_limitations"] = []
    res_meta = ev.evaluate_production_promotion_gate(missing_meta, approvals=approvals, root=ROOT)
    assert res_meta["promotion_allowed"] is False
    assert "invalid_decision_schema_version" in res_meta["violations"]
    assert "missing_three_schema_versions" in res_meta["violations"]
    assert "missing_stop_id" in res_meta["violations"]
    assert "missing_known_limitations" in res_meta["violations"]

    # Missing pinned input digest & dependency gate failure
    missing_input = copy.deepcopy(RECEIPT)
    del missing_input["input_digests"]["docs/release/beta.md"]
    missing_input["dependency_gates"]["e14_wp16_restore_drill_passed"] = False
    res_input = ev.evaluate_production_promotion_gate(missing_input, approvals=approvals, root=ROOT)
    assert res_input["promotion_allowed"] is False
    assert "missing_input_digest:docs/release/beta.md" in res_input["violations"]
    assert "dependency_gate_not_passed:e14_wp16_restore_drill_passed" in res_input["violations"]


# --- 3. Disposable rollback and incident ownership rehearsal ----------------


@pytest.mark.parametrize("incident_class", ev.REQUIRED_INCIDENT_CLASSES)
def test_rehearse_rollback_and_incident_ownership_in_disposable_env(
    incident_class: str,
) -> None:
    cand_digest = RECEIPT["decision_record"]["artifact_digest"]

    smoke_fail = ev.rehearse_rollback_and_incident_ownership(
        incident_class=incident_class,
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        smoke_check_passed=False,
        root=ROOT,
    )
    assert smoke_fail["rehearsal_passed"] is True
    assert smoke_fail["promotion_blocked"] is True
    assert smoke_fail["rollback_executed"] is True
    assert smoke_fail["restored_version"] == ev.ROLLBACK_TARGET_VERSION
    assert smoke_fail["restored_digest"] == ev.ROLLBACK_TARGET_DIGEST
    assert smoke_fail["compute_opt_in"] is False
    assert smoke_fail["operational_approval_granted"] is False
    assert smoke_fail["disposition"] == "expected_fail_blocked"
    assert smoke_fail["reason"] == "smoke_check_failure_rolled_back"

    digest_mismatch = ev.rehearse_rollback_and_incident_ownership(
        incident_class=incident_class,
        candidate_digest="sha256:" + ("f" * 64),
        expected_digest=cand_digest,
        smoke_check_passed=True,
        root=ROOT,
    )
    assert digest_mismatch["rollback_executed"] is True
    assert digest_mismatch["promotion_blocked"] is True
    assert digest_mismatch["reason"] == "candidate_digest_mismatch_rolled_back"

    healthy = ev.rehearse_rollback_and_incident_ownership(
        incident_class=incident_class,
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        smoke_check_passed=True,
        root=ROOT,
    )
    assert healthy["rehearsal_passed"] is True
    assert healthy["rollback_executed"] is False
    assert healthy["disposition"] == "observed_pass"
    assert healthy["operational_approval_granted"] is False


def test_incident_ownership_negative_controls_fail_closed() -> None:
    cand_digest = RECEIPT["decision_record"]["artifact_digest"]

    prod_env = ev.rehearse_rollback_and_incident_ownership(
        environment="production",
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        root=ROOT,
    )
    assert prod_env["rehearsal_passed"] is False
    assert prod_env["disposition"] == "not_supported"

    unknown_cls = ev.rehearse_rollback_and_incident_ownership(
        incident_class="unknown_incident",
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        root=ROOT,
    )
    assert unknown_cls["rehearsal_passed"] is False
    assert unknown_cls["disposition"] == "expected_fail_blocked"

    self_approved = ev.rehearse_rollback_and_incident_ownership(
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        operator_role="SRE_ENGINEER",
        approver_role="SRE_ENGINEER",
        root=ROOT,
    )
    assert self_approved["rehearsal_passed"] is False
    assert self_approved["reason"] == "self_approval_disallowed_for_incident_recovery"

    missing_owner = ev.rehearse_rollback_and_incident_ownership(
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        containment_owner="UNKNOWN_ROLE",
        root=ROOT,
    )
    assert missing_owner["rehearsal_passed"] is False
    assert missing_owner["reason"] == "invalid_or_missing_incident_owner:containment_owner"

    unredacted = ev.rehearse_rollback_and_incident_ownership(
        candidate_digest=cand_digest,
        expected_digest=cand_digest,
        comms_redacted=False,
        root=ROOT,
    )
    assert unredacted["rehearsal_passed"] is False
    assert unredacted["reason"] == "unredacted_incident_communication_blocked"


# --- 4. Fail-closed receipt negative & boundary cases -----------------------


@pytest.mark.parametrize(
    "neg_id",
    [
        "PRD-06-NEG-MISSING-EVIDENCE-BLOCKS-PROMOTION",
        "PRD-07-NEG-MISSING-SIGNOFF-OR-SELF-APPROVAL-BLOCKED",
        "PRD-08-NEG-ROLLBACK-AND-INCIDENT-OWNERSHIP-REHEARSAL",
        "PRD-09-NEG-CORRUPT-RESTORE-AND-MISSING-MIGRATION-BLOCKED",
        "PRD-10-NEG-CATALOG-LEAK-AND-COMPUTE-OPT-IN-BLOCKED",
    ],
)
def test_failed_negative_control_blocks_receipt(neg_id: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    for chk in broken["checks"]:
        if chk["case_id"] == neg_id:
            chk["actual_disposition"] = "observed_pass"
    res = ev.evaluate_production_readiness_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert res["decision"] == "block"
    assert f"negative_control_failed:{neg_id}" in res["violations"]


@pytest.mark.parametrize(
    "flag",
    [
        "compute_opt_in",
        "may_execute_compute",
        "implicit_deploy_allowed",
        "operational_approval_granted",
        "live_workload_execution_allowed",
        "production_records_allowed",
        "mutating_endpoints_allowed",
        "byod_allowed",
    ],
)
def test_enabled_execution_control_blocks_receipt(flag: str) -> None:
    broken = copy.deepcopy(RECEIPT)
    broken["execution_controls"][flag] = True
    res = ev.evaluate_production_readiness_receipt(broken, root=ROOT)
    assert res["valid"] is False
    assert f"execution_control_violation:{flag}" in res["violations"]


def test_digest_tamper_stale_evidence_and_boundary_violations_block_receipt() -> None:
    art = ev.build_production_candidate_artifact()
    tampered = ev.evaluate_production_readiness_receipt(
        copy.deepcopy(RECEIPT),
        root=ROOT,
        artifact_bytes=art["artifact_bytes"] + b"x",
    )
    assert tampered["valid"] is False
    assert "artifact_digest_mismatch" in tampered["violations"]

    stale = copy.deepcopy(RECEIPT)
    stale["evidence_age_days"] = 31
    res_stale = ev.evaluate_production_readiness_receipt(stale, root=ROOT)
    assert res_stale["valid"] is False
    assert "stale_or_invalid_evidence" in res_stale["violations"]

    broken = copy.deepcopy(RECEIPT)
    broken["collections_boundary"]["unit_identifiers_in_catalogs"] = True
    broken["checks"][0]["cross_tenant_writes"] = 1
    broken["checks"][0]["raw_lineage"]["collection"] = "hardware_catalog"
    broken["checks"][10]["unknown_fields"] = ["environment.live_production_cluster"]
    broken["checks"][11]["actual_disposition"] = "observed_pass"
    broken["approval_matrix"][0]["human_operational_signoff"] = "approved"
    broken["non_covered_cases"] = []
    res_b = ev.evaluate_production_readiness_receipt(broken, root=ROOT)
    assert res_b["valid"] is False
    assert "unit_identifiers_in_catalogs" in res_b["violations"]
    assert "nonzero_check_counter:cross_tenant_writes:PRD-01-CANDIDATE-ARTIFACT-AND-IMAGE-DIGESTS" in res_b["violations"]
    assert "invalid_raw_lineage:PRD-01-CANDIDATE-ARTIFACT-AND-IMAGE-DIGESTS" in res_b["violations"]
    assert "unknown_unsupported_conflated:PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE" in res_b["violations"]
    assert "emulator_labeled_native:PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED" in res_b["violations"]
    assert "synthetic_receipt_claims_human_signoff:operational" in res_b["violations"]
    assert "missing_non_covered_cases" in res_b["violations"]


# --- 5. Independent runbook vs receipt comparison (ST01) ------------------


def test_runbook_decision_digests_approvals_and_outcomes_match_receipt() -> None:
    decision_match = re.search(
        r"\*\*Runbook decision \(`overall_decision`\):\*\*\s*`([^`]+)`", RUNBOOK
    )
    assert decision_match is not None
    assert decision_match.group(1) == RECEIPT["overall_decision"]

    approval_match = re.search(
        r"\*\*Operational approval:\*\*\s*`(true|false)`", RUNBOOK
    )
    assert approval_match is not None
    assert (
        approval_match.group(1) == "true"
    ) is RECEIPT["execution_controls"]["operational_approval_granted"]

    for disp in ("observed_pass", "expected_fail_blocked", "not_run", "not_supported"):
        assert f"`{disp}`" in RUNBOOK

    dr = RECEIPT["decision_record"]
    assert RECEIPT["version"] in RUNBOOK
    assert dr["decision_id"] in RUNBOOK
    assert dr["artifact_id"] in RUNBOOK
    assert dr["artifact_digest"] in RUNBOOK
    for img_digest in dr["image_digests"].values():
        assert img_digest in RUNBOOK
    for comp_digest in dr["component_digests"].values():
        assert comp_digest in RUNBOOK
    assert dr["validated_restoration"]["backup_digest"] in RUNBOOK
    assert dr["validated_restoration"]["recovery_point_id"] in RUNBOOK
    assert dr["documented_stop"]["stop_id"] in RUNBOOK
    assert dr["documented_stop"]["rollback_target_digest"] in RUNBOOK

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        assert expected_sha in RUNBOOK, f"digest missing in runbook for {rel_path}"

    for lim in dr["known_limitations"]:
        assert f"`{lim['limitation_id']}`" in RUNBOOK
        assert lim["owner"] in RUNBOOK

    for role in dr["accountable_owners"].values():
        assert role in RUNBOOK

    for gate in RECEIPT["approval_matrix"]:
        pat = re.compile(
            rf"\|\s*`{re.escape(gate['pillar'])}`\s*\|\s*`{re.escape(gate['gate_id'])}`\s*\|\s*"
            rf"`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|"
        )
        gm = pat.search(RUNBOOK)
        assert gm is not None, f"missing approval matrix row: {gate['pillar']}"
        assert gm.group(1) == gate["owner"]
        assert gm.group(2) == gate["offline_synthetic_rehearsal"]
        assert gm.group(3) == gate["human_operational_signoff"]

    by_id = {c["case_id"]: c for c in RECEIPT["checks"]}
    for case_id, check in by_id.items():
        pattern = re.compile(
            rf"\|\s*`{re.escape(case_id)}`\s*\|\s*`([^`]+)`\s*\|\s*"
            rf"`([^`]+)`\s*->\s*`([^`]+)`\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|"
        )
        m = pattern.search(RUNBOOK)
        assert m is not None, f"missing or malformed matrix row in runbook: {case_id}"
        assert m.group(1) == check["surface"]
        assert m.group(2) == check["expected_disposition"]
        assert m.group(3) == check["actual_disposition"]
        assert check["status"] in m.group(4) and check["reason"] in m.group(4)
        assert m.group(5) == check["owner"]

    # Confirm unknown, unsupported, rejected, and deferred cases exist in both.
    assert by_id["PRD-04-THREE-COLLECTIONS-AND-EXPLICIT-UNKNOWNS"]["unknown_fields"]
    assert (
        by_id["PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE"]["actual_disposition"]
        == "not_supported"
    )
    assert (
        by_id["PRD-06-NEG-MISSING-EVIDENCE-BLOCKS-PROMOTION"]["actual_disposition"]
        == "expected_fail_blocked"
    )
    assert (
        by_id["PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED"]["actual_disposition"]
        == "not_run"
    )

    for item in RECEIPT["non_covered_cases"]:
        cid = item["case_id"]
        nc_match = re.search(
            rf"\|\s*`{re.escape(cid)}`\s*\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|",
            RUNBOOK,
        )
        assert nc_match is not None, f"missing non_covered row: {cid}"
        assert nc_match.group(1) == item["disposition"]
        assert nc_match.group(2) == item["owner"]


def test_runbook_links_resolve_and_no_secrets_present() -> None:
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", RUNBOOK):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken relative link: {target}"
        assert str(resolved).startswith(str(ROOT)), target

    serialized = json.dumps(RECEIPT)
    for marker in ev.SECRET_PATTERNS:
        assert marker not in RUNBOOK
        assert marker not in serialized
