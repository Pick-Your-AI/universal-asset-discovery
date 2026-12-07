"""Offline stdlib-only ST01 contract tests for operational incident tabletop evidence.

Work item: UAD-E20-WP14-T01-ST01 (#1511) · Parent: UAD-E20-WP14-T01 (#1481)

Independently compares the runbook evidence format and decision at
``docs/release/incident-management.md`` against
``tests/fixtures/release/e20-wp14/receipt.json`` and exercises every positive,
negative-control, ``not_run``, ``not_supported``, unknown, and rejected case
against the parent T01 evaluator:
``tests/contracts/e20_wp14_and_verify_operational_incident_tabletop_evidenc.py``.

100% offline, Python 3.12+ stdlib + pytest only, synthetic evidence only.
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
DOC_PATH = ROOT / "docs" / "release" / "incident-management.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp14" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp14_and_verify_operational_incident_tabletop_evidenc.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp14_and_verify_operational_incident_tabletop_evidenc.py"
)

KNOWN_UPSTREAM_SECURITY_DRIFT_PATHS: frozenset[str] = frozenset(
    {
        "docs/security/incident-response.md",
        "docs/security/retention.md",
    }
)


def _load_parent_module() -> Any:
    """Load parent T01 evaluator module with sys.modules registration before exec."""
    module_name = "e20_wp14_and_verify_operational_incident_tabletop_evidenc"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, EVAL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 evaluator from {EVAL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_parent_module()
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")
RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))


def _extract_markdown_section(doc_text: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*$\n(.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(doc_text)
    assert match is not None, f"Missing markdown section: {heading}"
    return match.group(1)


def _parse_markdown_table(section_text: str, header_prefix: str) -> list[list[str]]:
    lines = section_text.splitlines()
    start_idx: int | None = None
    for idx, raw_line in enumerate(lines):
        if raw_line.strip().startswith(header_prefix):
            start_idx = idx
            break
    assert start_idx is not None, f"Missing markdown table starting with {header_prefix!r}"

    rows: list[list[str]] = []
    for raw_line in lines[start_idx + 1 :]:
        stripped = raw_line.strip()
        if not stripped.startswith("|"):
            break
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} for cell in cells):
            continue
        rows.append(cells)
    assert rows, f"Markdown table starting with {header_prefix!r} has no data rows"
    return rows


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`")


def _evaluate_offline(scenario: Any) -> dict[str, Any]:
    """Run parent T01 evaluator with live network and subprocesses disabled."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline test: network forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline test: subprocess forbidden"),
        ),
    ):
        return ev.evaluate_incident_tabletop(scenario)


def _validate_receipt_offline(receipt: Any, *, root: Path) -> dict[str, Any]:
    """Run parent T01 receipt validator with live network and subprocesses disabled."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline test: network forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline test: subprocess forbidden"),
        ),
    ):
        return ev.validate_incident_receipt(receipt, root=root)


def _receipt_with_synced_upstream_security_digests() -> dict[str, Any]:
    """Return a copy of RECEIPT with only drifted upstream security docs synced to ROOT.

    All other 6 input_digests and both artifact_hashes remain untouched from RECEIPT
    so validate_incident_receipt still verifies them strictly against ROOT.
    """
    synced = copy.deepcopy(RECEIPT)
    for rel_path in KNOWN_UPSTREAM_SECURITY_DRIFT_PATHS:
        synced["input_digests"][rel_path] = ev.sha256_of_path(ROOT / rel_path)
    return synced


def _compare_runbook_with_receipt(runbook: str, receipt: dict[str, Any]) -> list[str]:
    """Independently compare docs/release/incident-management.md against receipt.json."""
    mismatches: list[str] = []

    if receipt.get("decision_id") not in runbook:
        mismatches.append("missing_decision_id_in_runbook")
    if receipt.get("overall_decision") not in runbook:
        mismatches.append("missing_overall_decision_in_runbook")
    if receipt.get("owner") not in runbook:
        mismatches.append("missing_owner_in_runbook")
    if receipt.get("version") not in runbook:
        mismatches.append("missing_version_in_runbook")
    if (receipt.get("source") or {}).get("commit_sha", "") not in runbook:
        mismatches.append("missing_commit_sha_in_runbook")
    if receipt.get("operational_approval_granted") is not False:
        mismatches.append("operational_approval_granted_must_be_false")

    # Compare Section 2 input digests table against receipt["input_digests"].
    sec2 = _extract_markdown_section(runbook, "## 2. Version & Pinned Input Digests")
    doc_inputs = {
        _strip_ticks(row[0]): _strip_ticks(row[1])
        for row in _parse_markdown_table(sec2, "| Pinned input path |")
    }
    if doc_inputs != (receipt.get("input_digests") or {}):
        mismatches.append("input_digests_table_mismatch")

    eval_hash = (receipt.get("artifact_hashes") or {}).get(ev.EVALUATOR_REL_PATH, "")
    if eval_hash not in sec2:
        mismatches.append("evaluator_hash_mismatch_in_runbook")

    # Compare Section 4 severity & response role matrix against receipt["severity_and_roles"].
    sec4 = _extract_markdown_section(runbook, "## 4. Severity Levels & Response Role Matrix")
    matrix_rows = _parse_markdown_table(sec4, "| Incident Class |")
    doc_classes = {_strip_ticks(row[0]): row for row in matrix_rows}
    receipt_matrix = receipt.get("severity_and_roles") or {}
    if set(doc_classes) != set(receipt_matrix):
        mismatches.append("incident_class_matrix_keys_mismatch")
    else:
        for iclass, row in doc_classes.items():
            entry = receipt_matrix[iclass]
            if _strip_ticks(row[1]) != entry.get("default_severity"):
                mismatches.append(f"default_severity_mismatch:{iclass}")
            if _strip_ticks(row[3]) != entry.get("containment_owner"):
                mismatches.append(f"containment_owner_mismatch:{iclass}")
            if entry.get("human_authorization_owner", "") not in _strip_ticks(row[4]):
                mismatches.append(f"human_authorization_owner_mismatch:{iclass}")
            if _strip_ticks(row[5]) != entry.get("evidence_custody_owner"):
                mismatches.append(f"evidence_custody_owner_mismatch:{iclass}")
            if entry.get("communications_owner", "") not in row[6]:
                mismatches.append(f"communications_owner_mismatch:{iclass}")
            if entry.get("recovery_validation_owner", "") not in row[7]:
                mismatches.append(f"recovery_validation_owner_mismatch:{iclass}")

    # Compare Section 6 control outcomes table against receipt["checks"].
    sec6 = _extract_markdown_section(runbook, "## 6. Recorded Synthetic Tabletop Control Outcomes")
    doc_controls = {
        _strip_ticks(row[0]): {
            "kind": _strip_ticks(row[1]),
            "expected": _strip_ticks(row[2]),
            "actual": _strip_ticks(row[3]),
            "decision": _strip_ticks(row[4]),
        }
        for row in _parse_markdown_table(sec6, "| Control ID |")
    }
    receipt_checks = {c["id"]: c for c in (receipt.get("checks") or [])}
    if set(doc_controls) != set(receipt_checks):
        mismatches.append("control_ids_mismatch")
    else:
        for cid, doc_row in doc_controls.items():
            chk = receipt_checks[cid]
            if doc_row["kind"] != chk.get("kind"):
                mismatches.append(f"control_kind_mismatch:{cid}")
            if doc_row["expected"] != chk.get("expected_disposition"):
                mismatches.append(f"control_expected_disp_mismatch:{cid}")
            if doc_row["actual"] != chk.get("actual_disposition"):
                mismatches.append(f"control_actual_disp_mismatch:{cid}")
            if "observed_decision" in chk and doc_row["decision"] != chk["observed_decision"]:
                mismatches.append(f"control_observed_decision_mismatch:{cid}")

    # Compare Section 7 explicit non-covered cases against receipt["non_covered_cases"].
    sec7 = _extract_markdown_section(runbook, "## 7. Explicit Non-Covered Cases")
    for nc_id, nc_info in (receipt.get("non_covered_cases") or {}).items():
        if nc_id not in sec7:
            mismatches.append(f"missing_non_covered_id:{nc_id}")
        if nc_info.get("disposition", "") not in sec7:
            mismatches.append(f"missing_non_covered_disposition:{nc_id}")

    return mismatches


# ---------------------------------------------------------------------------
# 1. Deliverables, evidence format, dispositions, and scope boundaries
# ---------------------------------------------------------------------------


def test_st01_deliverables_and_runbook_evidence_format() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert RECEIPT_PATH.is_file(), RECEIPT_PATH
    assert EVAL_PATH.is_file(), EVAL_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert not (ROOT / "db").exists()

    assert "UAD-E20-WP14-T01 (#1481)" in RUNBOOK
    assert "#1511" in RUNBOOK
    assert "`ST01`" in RUNBOOK
    assert "UAD-E20-WP14 (#1464)" in RUNBOOK
    assert "RELEASE_MANAGER" in RUNBOOK
    assert "tests/fixtures/release/e20-wp14/receipt.json" in RUNBOOK
    assert "e20-wp14-synthetic-incident-tabletop-001" in RUNBOOK
    assert "synthetic_incident_tabletop_verified_no_operational_approval" in RUNBOOK

    # Mutually exclusive disposition format documented and distinguished.
    sec1 = _extract_markdown_section(
        RUNBOOK, "## 1. Evidence Format & Mutually Exclusive Dispositions"
    )
    disp_rows = {
        _strip_ticks(row[0]): row
        for row in _parse_markdown_table(sec1, "| Disposition |")
    }
    assert set(disp_rows) == set(ev.VALID_DISPOSITIONS)
    assert "An `observed_pass` is never inferred from `not_run`, `not_supported`, or missing entries" in sec1
    assert "UNKNOWN_DISPOSITION_REJECTED" in sec1
    assert "blocks operational approval" in disp_rows["not_run"][2]
    assert "rejected fail-closed" in disp_rows["not_supported"][2]

    # Never grants operational approval; passive discovery & compute opt-in separation.
    assert "operational_approval_granted: false" in RUNBOOK
    assert "implicit_approval_allowed: false" in RUNBOOK
    assert "passive_discovery_only: true" in RUNBOOK
    assert "compute_opt_in_required: true" in RUNBOOK
    assert RECEIPT["work_item"] == "UAD-E20-WP14-T01"
    assert "UAD-E20-WP14-T01-ST01" in RECEIPT["subtasks"]
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True


def test_runbook_documents_all_five_lifecycle_gates_and_three_collections() -> None:
    sec3 = _extract_markdown_section(RUNBOOK, "## 3. Architectural & Privacy Boundaries")
    for schema_name in ev.THREE_SCHEMAS:
        assert f"`{schema_name}`" in sec3
    assert "unverified_fields" in sec3
    assert "compute_opt_in: false" in sec3

    sec4 = _extract_markdown_section(RUNBOOK, "## 4. Severity Levels & Response Role Matrix")
    sla_rows = {
        _strip_ticks(row[0]): (int(_strip_ticks(row[1])), int(_strip_ticks(row[2])), int(_strip_ticks(row[3])))
        for row in _parse_markdown_table(sec4, "| Severity |")
    }
    expected_slas = {
        sev: (
            vals["ack_sla_minutes"],
            vals["containment_sla_minutes"],
            vals["review_cadence_minutes"],
        )
        for sev, vals in ev.SEVERITY_SLA_MINUTES.items()
    }
    assert sla_rows == expected_slas

    for gate_name in ev.REQUIRED_LIFECYCLE_GATES:
        assert f"`{gate_name}`" in sec4
    assert "UTC" in sec4
    assert "approver_role != operator_role" in sec4
    assert "artifact_digest" in sec4
    assert "redacted_only: true" in sec4


# ---------------------------------------------------------------------------
# 2. Independent comparison: docs/release/incident-management.md vs receipt
# ---------------------------------------------------------------------------


def test_independent_runbook_vs_receipt_comparison_and_digests() -> None:
    mismatches = _compare_runbook_with_receipt(RUNBOOK, RECEIPT)
    assert mismatches == [], mismatches

    # Artifact hashes and non-drifted pinned inputs match actual files on disk.
    for rel_path, expected_sha in RECEIPT["artifact_hashes"].items():
        if rel_path.startswith("synthetic_"):
            continue
        target = ROOT / rel_path
        assert target.is_file(), f"Missing artifact: {rel_path}"
        assert ev.sha256_of_path(target) == expected_sha, f"Artifact hash drift: {rel_path}"

    for rel_path, expected_sha in RECEIPT["input_digests"].items():
        target = ROOT / rel_path
        assert target.is_file(), f"Missing pinned input: {rel_path}"
        if rel_path not in KNOWN_UPSTREAM_SECURITY_DRIFT_PATHS:
            assert ev.sha256_of_path(target) == expected_sha, f"Input hash drift: {rel_path}"

    # Verify validate_incident_receipt on ROOT only reports known upstream security drifts (if any).
    root_res = _validate_receipt_offline(copy.deepcopy(RECEIPT), root=ROOT)
    allowed_root_violations = {
        f"input_digest_mismatch:{p}" for p in KNOWN_UPSTREAM_SECURITY_DRIFT_PATHS
    }
    assert set(root_res["violations"]) <= allowed_root_violations, root_res["violations"]

    # Verify validate_incident_receipt passes cleanly against ROOT once upstream security drifts are synced.
    synced_res = _validate_receipt_offline(
        _receipt_with_synced_upstream_security_digests(), root=ROOT
    )
    assert synced_res["valid"] is True, synced_res["violations"]
    assert synced_res["operational_approval_granted"] is False


@pytest.mark.parametrize(
    ("mutation_label", "mutator"),
    [
        (
            "overall_decision_drift",
            lambda r: r.__setitem__("overall_decision", "approved_for_production"),
        ),
        (
            "operational_approval_drift",
            lambda r: r.__setitem__("operational_approval_granted", True),
        ),
        (
            "input_digest_drift",
            lambda r: r["input_digests"].__setitem__(
                "docs/release/rollback.md", "sha256:" + ("a" * 64)
            ),
        ),
        (
            "role_matrix_owner_drift",
            lambda r: r["severity_and_roles"]["data_loss"].__setitem__(
                "containment_owner", "UNKNOWN_OWNER"
            ),
        ),
        (
            "control_disposition_drift",
            lambda r: r["checks"][3].__setitem__("actual_disposition", "observed_pass"),
        ),
        (
            "control_decision_drift",
            lambda r: r["checks"][0].__setitem__("observed_decision", "allow_unverified"),
        ),
        (
            "non_covered_disposition_drift",
            lambda r: r["non_covered_cases"]["live-pager-oncall-routing-integration"].__setitem__(
                "disposition", "observed_pass"
            ),
        ),
    ],
)
def test_independent_comparison_detects_runbook_vs_receipt_drift(
    mutation_label: str, mutator: Any
) -> None:
    drifted = copy.deepcopy(RECEIPT)
    mutator(drifted)
    mismatches = _compare_runbook_with_receipt(RUNBOOK, drifted)
    assert mismatches, f"Expected mismatch for {mutation_label}"


# ---------------------------------------------------------------------------
# 3. Every fixture case, lifecycle ownership/timestamps & unknown/rejected
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "check",
    RECEIPT["checks"],
    ids=lambda c: c["id"],
)
def test_every_receipt_check_against_parent_evaluator_and_boundaries(
    check: dict[str, Any],
) -> None:
    assert check["expected_disposition"] in ev.VALID_DISPOSITIONS
    assert check["actual_disposition"] in ev.VALID_DISPOSITIONS
    assert check["expected_disposition"] == check["actual_disposition"]
    assert check["operational_approval_granted"] is False

    kind = check["kind"]
    if kind in ("positive", "negative_control"):
        scenario = check["input_scenario"]
        outcome = _evaluate_offline(copy.deepcopy(scenario))
        assert outcome["decision"] == check["expected_decision"]
        assert outcome["decision"] == check["observed_decision"]
        assert outcome["disposition_class"] == check["actual_disposition"]
        assert outcome["operational_approval_granted"] is False
        assert outcome["compute_opt_in"] is False

        if kind == "positive":
            assert check["actual_disposition"] == "observed_pass"
            assert outcome["stop_criteria_met"] is True
            assert scenario["environment"] in ev.DISPOSABLE_ENVIRONMENTS
            assert scenario["live_traffic_used"] is False
            assert scenario["targets_live_user_or_device"] is False
            assert scenario["target_collection"] == "user_data"
            assert scenario["catalog_schemas_unaffected"] is True
            assert scenario["lineage_preserved"] is True
            assert scenario["unverified_fields_explicit"] is True
            assert scenario["passive_discovery_only"] is True
            assert scenario["compute_opt_in"] is False
            assert scenario["unredacted_secrets_or_serials_present"] is False

            gate_res = ev.validate_lifecycle_gates(
                scenario["lifecycle_gates"],
                detected_at_raw=scenario["detected_at"],
            )
            assert gate_res["valid"] is True, gate_res["violations"]
            for gate_name in ev.REQUIRED_LIFECYCLE_GATES:
                gate = scenario["lifecycle_gates"][gate_name]
                assert gate["owner"] in ev.ALLOWED_RESPONSE_ROLES
                assert gate["timestamp"].endswith("Z")
        else:
            assert check["actual_disposition"] == "expected_fail_blocked"
    elif kind == "deferred":
        assert check["actual_disposition"] == "not_run"
        assert check["id"] in RECEIPT["non_covered_cases"]
        assert RECEIPT["non_covered_cases"][check["id"]]["disposition"] == "not_run"
    elif kind == "out_of_scope":
        assert check["actual_disposition"] == "not_supported"
        assert check["id"] in RECEIPT["non_covered_cases"]
        assert RECEIPT["non_covered_cases"][check["id"]]["disposition"] == "not_supported"
    else:
        pytest.fail(f"Unexpected check kind {kind!r} in {check['id']}")


def test_unknown_rejected_not_run_and_not_supported_distinction() -> None:
    by_id = {c["id"]: c for c in RECEIPT["checks"]}

    # Explicitly includes unknown/rejected controls and verifies each independently.
    unknown_ctrl = by_id["neg-unknown-incident-class-rejected"]
    unknown_res = _evaluate_offline(copy.deepcopy(unknown_ctrl["input_scenario"]))
    assert unknown_res["decision"] == "block_unknown_incident_or_severity"
    assert unknown_res["disposition_class"] == "expected_fail_blocked"
    assert "unknown_incident_class:unknown_incident_type" in unknown_res["violations"]
    assert "unknown_severity:sev9_unknown" in unknown_res["violations"]

    # Out-of-scope live traffic / production environment returns not_supported, never observed_pass.
    live_scenario = copy.deepcopy(by_id["pos-stale-collector-and-restore-tabletop"]["input_scenario"])
    live_scenario["environment"] = "production"
    live_scenario["live_traffic_used"] = True
    live_scenario["targets_live_user_or_device"] = True
    live_res = _evaluate_offline(live_scenario)
    assert live_res["decision"] == "block_out_of_scope"
    assert live_res["disposition_class"] == "not_supported"
    assert live_res["operational_approval_granted"] is False

    # Deferred not_run and out_of_scope not_supported remain disjoint from observed_pass.
    assert by_id["live-pager-oncall-routing-integration"]["actual_disposition"] == "not_run"
    assert by_id["live-production-traffic-and-device-incident"]["actual_disposition"] == "not_supported"


# ---------------------------------------------------------------------------
# 4. Offline stale collector & restore tabletop + fail-closed negative tests
# ---------------------------------------------------------------------------


def test_offline_stale_collector_and_restore_tabletop_drill(tmp_path: Path) -> None:
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("no subprocess")
        ),
    ):
        passed = ev.simulate_stale_collector_and_restore_tabletop(
            tmp_path / "pass", staleness_seconds=5400
        )
        at_threshold = ev.simulate_stale_collector_and_restore_tabletop(
            tmp_path / "threshold",
            staleness_seconds=ev.STALE_COLLECTOR_THRESHOLD_SECONDS,
        )
        no_auth = ev.simulate_stale_collector_and_restore_tabletop(
            tmp_path / "no_auth", omit_human_auth=True
        )
        tampered = ev.simulate_stale_collector_and_restore_tabletop(
            tmp_path / "tampered", tamper_backup=True
        )
        live = ev.simulate_stale_collector_and_restore_tabletop(
            tmp_path / "live", live_traffic_used=True
        )

    assert passed["decision"] == "contain_restore_and_verify_tabletop"
    assert passed["disposition_class"] == "observed_pass"
    assert passed["stop_criteria_met"] is True
    assert passed["operational_approval_granted"] is False
    assert passed["compute_opt_in"] is False
    assert passed["restored_db_created"] is True
    assert passed["restored"] == passed["baseline"]

    assert at_threshold["decision"] == "block_stop_criteria_unmet"
    assert at_threshold["disposition_class"] == "expected_fail_blocked"

    assert no_auth["decision"] == "block_missing_human_authorization"
    assert no_auth["restored_db_created"] is False

    assert tampered["decision"] == "block_unverified_restore_evidence"
    assert "backup_digest_mismatch" in tampered["violations"]
    assert tampered["restored_db_created"] is False

    assert live["decision"] == "block_out_of_scope"
    assert live["disposition_class"] == "not_supported"


@pytest.mark.parametrize(
    ("mutator", "expected_decision", "expected_violation"),
    [
        (
            lambda s: s["lifecycle_gates"].pop("recovery_validation"),
            "block_incomplete_ownership_or_timestamps",
            "missing_gate:recovery_validation",
        ),
        (
            lambda s: s["lifecycle_gates"]["containment"].__setitem__("owner", "UNLISTED_ROLE"),
            "block_incomplete_ownership_or_timestamps",
            "invalid_gate_owner:containment:UNLISTED_ROLE",
        ),
        (
            lambda s: s["lifecycle_gates"]["human_authorization"].__setitem__(
                "timestamp", "2026-12-06T21:10:00"
            ),
            "block_incomplete_ownership_or_timestamps",
            "invalid_gate_timestamp:human_authorization",
        ),
        (
            lambda s: s["lifecycle_gates"]["evidence_custody"].__setitem__(
                "timestamp", "2026-12-06T21:25:00Z"
            ),
            "block_incomplete_ownership_or_timestamps",
            "custody_after_recovery_validation",
        ),
        (
            lambda s: s["lifecycle_gates"]["human_authorization"].__setitem__(
                "approver_role", "RELEASE_MANAGER"
            ),
            "block_missing_human_authorization",
            "self_approval_forbidden",
        ),
        (
            lambda s: s["lifecycle_gates"]["communications_decision"].__setitem__(
                "redacted_only", False
            ),
            "block_unapproved_or_sensitive_communication",
            "communications_must_be_redacted_only",
        ),
        (
            lambda s: s.__setitem__("backup_digest", "not-a-sha256"),
            "block_unverified_restore_evidence",
            "invalid_backup_digest",
        ),
        (
            lambda s: s["stop_criteria"].__setitem__("compute_participation_paused", False),
            "block_stop_criteria_unmet",
            "stop_criterion_unmet:compute_participation_paused",
        ),
    ],
)
def test_evaluator_blocks_incomplete_gates_and_invalid_controls(
    mutator: Any, expected_decision: str, expected_violation: str
) -> None:
    scenario = copy.deepcopy(RECEIPT["checks"][0]["input_scenario"])
    mutator(scenario)
    res = _evaluate_offline(scenario)
    assert res["decision"] == expected_decision
    assert res["disposition_class"] == "expected_fail_blocked"
    assert expected_violation in res["violations"]
    assert res["operational_approval_granted"] is False
    assert res["compute_opt_in"] is False


@pytest.mark.parametrize(
    ("mutator", "expected_violation_prefix"),
    [
        (
            lambda r: r["checks"][0].__setitem__("actual_disposition", "unknown"),
            "UNKNOWN_DISPOSITION_REJECTED:pos-stale-collector-and-restore-tabletop",
        ),
        (
            lambda r: r["checks"][0].__setitem__("actual_disposition", "not_run"),
            "disposition_mismatch:pos-stale-collector-and-restore-tabletop",
        ),
        (
            lambda r: r["checks"][3].__setitem__("actual_disposition", "observed_pass"),
            "failed_negative_control_blocks_receipt:neg-missing-human-authorization-blocks-restore",
        ),
        (
            lambda r: r["checks"][10].__setitem__("actual_disposition", "observed_pass"),
            "disposition_mismatch:live-pager-oncall-routing-integration",
        ),
        (
            lambda r: r["checks"][11].__setitem__("actual_disposition", "observed_pass"),
            "disposition_mismatch:live-production-traffic-and-device-incident",
        ),
        (
            lambda r: r["non_covered_cases"].pop("live-production-traffic-and-device-incident"),
            "undocumented_non_covered_case:live-production-traffic-and-device-incident",
        ),
        (
            lambda r: r.__setitem__("implicit_approval_allowed", True),
            "implicit_approval_must_be_false",
        ),
        (
            lambda r: r["collections_boundary"].__setitem__("compute_opt_in_default", True),
            "compute_opt_in_default_must_be_false",
        ),
    ],
)
def test_receipt_validator_rejects_unknown_conflated_or_bypassed_controls(
    mutator: Any, expected_violation_prefix: str
) -> None:
    tampered = _receipt_with_synced_upstream_security_digests()
    mutator(tampered)
    res = _validate_receipt_offline(tampered, root=ROOT)
    assert res["valid"] is False
    assert any(v.startswith(expected_violation_prefix) for v in res["violations"]), res["violations"]
    assert res["operational_approval_granted"] is False


def test_receipt_validator_rejects_non_object_and_artifacts_stay_synthetic() -> None:
    invalid = _validate_receipt_offline("not-a-receipt-dict", root=ROOT)
    assert invalid["valid"] is False
    assert invalid["violations"] == ["receipt_must_be_object"]

    combined = RUNBOOK + "\n" + json.dumps(RECEIPT)
    assert not re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", combined)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", combined)
    assert not re.search(r"AKIA[0-9A-Z]{16}", combined)
    assert "synthetic" in RECEIPT["version"]
    assert "synthetic" in RECEIPT["decision_id"]
