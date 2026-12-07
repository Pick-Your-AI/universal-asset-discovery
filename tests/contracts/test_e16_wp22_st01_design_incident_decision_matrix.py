"""Offline stdlib-only contract tests for UAD-E16-WP22-T01-ST01 (#1299).

Exercises the time-bound incident severity decision matrix, ownership roles,
SLA boundaries, tenant-scope verification, escalation paths, recovery approval,
and post-incident review/closure transitions in
``tests/fixtures/security/incident-response.json`` and
``docs/security/incident-response.md`` against the parent T01 module
(``docs/security/e16_wp22_incident_triage_control_and_communication_requir.py``).
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp22_incident_triage_control_and_communication_requir.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp22_incident_triage_control_and_communication_requir.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "incident-response.json"
DOC_PATH = ROOT / "docs" / "security" / "incident-response.md"


def _load_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_module("uad_e16_wp22_t01_incident_response", PARENT_MODULE_PATH)
T01_TESTS = _load_module("uad_e16_wp22_t01_incident_response_tests", PARENT_TEST_PATH)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _parse_st01_tabletop_matrix(markdown: str) -> list[dict[str, str]]:
    pattern = re.compile(
        r"<!--\s*BEGIN\s+st01-decision-matrix-tabletops\s*-->(.*?)"
        r"<!--\s*END\s+st01-decision-matrix-tabletops\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown)
    assert match is not None, "missing st01-decision-matrix-tabletops marker block"
    rows: list[list[str]] = []
    for raw_line in match.group(1).strip().splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} and cell for cell in cells):
            continue
        rows.append(cells)
    assert len(rows) >= 2
    parsed: list[dict[str, str]] = []
    for cells in rows[1:]:
        assert len(cells) == 8, f"Expected 8 columns, got {len(cells)}: {cells}"
        parsed.append(
            {
                "exercise_id": cells[0],
                "incident_class": cells[1],
                "initial_severity": cells[2],
                "final_severity": cells[3],
                "ack_elapsed_minutes": cells[4],
                "triage_elapsed_minutes": cells[5],
                "escalated": cells[6],
                "final_state": cells[7],
            }
        )
    return parsed


def _build_negative_dossier(
    fixture: dict[str, Any],
    case: dict[str, Any],
) -> dict[str, Any]:
    tabletop_id = case["base_tabletop_id"]
    base = next(
        (
            ex
            for ex in fixture["st01_decision_matrix_tabletops"]["positive_tabletops"]
            if ex["exercise_id"] == tabletop_id
        ),
        None,
    )
    assert base is not None, f"Unknown base_tabletop_id: {tabletop_id}"
    dossier = copy.deepcopy(base)

    for key, val in case.get("dossier_overrides", {}).items():
        dossier[key] = copy.deepcopy(val)

    for idx_str, patch in case.get("timeline_patch", {}).items():
        idx = int(idx_str)
        for field, value in patch.items():
            dossier["timeline"][idx][field] = copy.deepcopy(value)

    drop_indices = set(case.get("drop_timeline_indices", ()))
    if drop_indices:
        dossier["timeline"] = [
            step for i, step in enumerate(dossier["timeline"]) if i not in drop_indices
        ]

    truncate_len = case.get("truncate_timeline_len")
    if truncate_len is not None:
        dossier["timeline"] = dossier["timeline"][: int(truncate_len)]

    return dossier


# --------------------------------------------------- layout, hygiene & doc-sync


def test_layout_synthetic_markers_and_parent_t01_invariants() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()

    for directory in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), f"fixture matched secret pattern: {label}"

    fixture = _load_fixture()
    assert "UAD-E16-WP22-T01-ST01" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True

    st01 = fixture["st01_decision_matrix_tabletops"]
    assert st01["issue"] == 1299
    assert st01["parent_issue"] == 1224
    assert st01["work_item"] == "UAD-E16-WP22-T01-ST01"
    assert st01["synthetic_only"] is True

    # Parent T01 invariants remain intact.
    T01_TESTS.test_fixture_is_synthetic_and_free_of_forbidden_keys()
    T01_TESTS.test_doc_sync_incident_classes_matches_fixture()
    T01_TESTS.test_doc_sync_severity_matrix_matches_fixture()
    T01_TESTS.test_doc_sync_state_transitions_matches_fixture()
    T01_TESTS.test_doc_sync_communication_channels_matches_fixture()


def test_doc_sync_st01_decision_matrix_tabletops() -> None:
    fixture = _load_fixture()
    doc = _load_doc()

    assert "UAD-E16-WP22-T01-ST01" in doc
    assert "#1299" in doc
    assert "test_e16_wp22_st01_design_incident_decision_matrix.py" in doc

    doc_rows = _parse_st01_tabletop_matrix(doc)
    tabletops = fixture["st01_decision_matrix_tabletops"]["positive_tabletops"]
    assert len(doc_rows) == len(tabletops)

    for doc_row, tabletop in zip(doc_rows, tabletops, strict=True):
        expected = tabletop["expected"]
        assert doc_row == {
            "exercise_id": tabletop["exercise_id"],
            "incident_class": tabletop["incident_class"],
            "initial_severity": tabletop["initial_severity"],
            "final_severity": expected["active_severity"],
            "ack_elapsed_minutes": f"{expected['ack_elapsed_minutes']}",
            "triage_elapsed_minutes": f"{expected['triage_elapsed_minutes']}",
            "escalated": str(expected["escalated"]).lower(),
            "final_state": expected["final_state"],
        }


def test_severity_matrix_ownership_slas_and_closure_paths() -> None:
    fixture = _load_fixture()
    matrix = T01_MOD.validate_severity_matrix(fixture["severity_matrix"])
    ordered = ["sev1_critical", "sev2_high", "sev3_medium", "sev4_low"]
    assert list(matrix) == ordered

    for sev in ordered:
        row = matrix[sev]
        assert row["acknowledge_sla_minutes"] <= row["triage_and_tenant_scope_sla_minutes"]
        assert row["triage_and_tenant_scope_sla_minutes"] <= row["escalation_sla_minutes"]
        assert row["escalation_sla_minutes"] <= row["next_review_cadence_minutes"]

    for field in (
        "acknowledge_sla_minutes",
        "triage_and_tenant_scope_sla_minutes",
        "escalation_sla_minutes",
        "next_review_cadence_minutes",
    ):
        vals = [matrix[sev][field] for sev in ordered]
        assert vals == sorted(vals) and vals[0] < vals[-1], (field, vals)

    # Verify transitions form a complete path from DETECTED to POST_INCIDENT_REVIEW and CLOSED.
    transitions = fixture["state_transitions"]
    edges: dict[str, set[str]] = {}
    for tr in transitions:
        edges.setdefault(tr["from_state"], set()).add(tr["to_state"])
    assert "ACKNOWLEDGED" in edges["DETECTED"]
    assert "TRIAGED_SCOPE_VERIFIED" in edges["ACKNOWLEDGED"]
    assert "CONTAINED" in edges["TRIAGED_SCOPE_VERIFIED"]
    assert "ESCALATED" in edges["ACKNOWLEDGED"]
    assert "ESCALATED" in edges["TRIAGED_SCOPE_VERIFIED"]
    assert "ESCALATED" in edges["CONTAINED"]
    assert "CONTAINED" in edges["ESCALATED"]
    assert "RECOVERY_APPROVED" in edges["CONTAINED"]
    assert "RECOVERED" in edges["RECOVERY_APPROVED"]
    assert "POST_INCIDENT_REVIEW" in edges["RECOVERED"]
    assert "CLOSED" in edges["POST_INCIDENT_REVIEW"]


# --------------------------------------------------- ST01 fixture replay


_FIXTURE_SNAPSHOT = _load_fixture()
_PARENT_EXERCISES = _FIXTURE_SNAPSHOT["paper_exercises"]
_ST01_POSITIVE = _FIXTURE_SNAPSHOT["st01_decision_matrix_tabletops"]["positive_tabletops"]
_ST01_NEGATIVE = _FIXTURE_SNAPSHOT["st01_decision_matrix_tabletops"]["negative_controls"]


@pytest.mark.parametrize(
    "exercise",
    _PARENT_EXERCISES,
    ids=[ex["exercise_id"] for ex in _PARENT_EXERCISES],
)
def test_parent_t01_paper_exercises_pass_decision_matrix(exercise: dict[str, Any]) -> None:
    policy = _load_fixture()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        summary = T01_MOD.evaluate_incident_dossier(copy.deepcopy(exercise), policy)
    assert summary["final_state"] == "CLOSED"
    assert summary["evidence_count"] >= 1
    assert summary["custody_receipt_count"] >= 2


@pytest.mark.parametrize(
    "tabletop",
    _ST01_POSITIVE,
    ids=[t["exercise_id"] for t in _ST01_POSITIVE],
)
def test_st01_positive_timeboxed_tabletops_trace_all_actions(tabletop: dict[str, Any]) -> None:
    policy = _load_fixture()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        summary = T01_MOD.evaluate_incident_dossier(copy.deepcopy(tabletop), policy)

    expected = tabletop["expected"]
    assert summary["final_state"] == expected["final_state"]
    assert summary["active_severity"] == expected["active_severity"]
    assert summary["ack_elapsed_minutes"] == expected["ack_elapsed_minutes"]
    assert summary["triage_elapsed_minutes"] == expected["triage_elapsed_minutes"]
    assert summary["escalated"] is expected["escalated"]

    # Trace assigned actions for recovery approval, review, and closure against severity matrix.
    matrix = T01_MOD.validate_severity_matrix(policy["severity_matrix"])
    final_sev_row = matrix[summary["active_severity"]]
    assert final_sev_row["severity_owner_role"] == expected["expected_owner_role"]
    assert final_sev_row["recovery_approval_role"] == expected["expected_recovery_approver"]
    assert final_sev_row["closure_approval_role"] == expected["expected_closure_approver"]

    by_event = {step["event"]: step for step in tabletop["timeline"]}
    assert by_event["approve_recovery"]["actor_role"] == final_sev_row["recovery_approval_role"]
    assert by_event["complete_review"]["actor_role"] == final_sev_row["severity_owner_role"]
    assert by_event["close_incident"]["actor_role"] == final_sev_row["closure_approval_role"]


@pytest.mark.parametrize(
    "neg_case",
    _ST01_NEGATIVE,
    ids=[c["case_id"] for c in _ST01_NEGATIVE],
)
def test_st01_negative_controls_fail_closed(neg_case: dict[str, Any]) -> None:
    fixture = _load_fixture()
    expected_code = T01_MOD.IncidentPolicyErrorCode(neg_case["expected_error_code"])

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        with pytest.raises(T01_MOD.IncidentPolicyError) as exc_info:
            if neg_case["target"] == "severity_matrix":
                bad_matrix = copy.deepcopy(fixture["severity_matrix"])
                row = bad_matrix[int(neg_case["severity_row_index"])]
                for field, value in neg_case["severity_row_override"].items():
                    row[field] = copy.deepcopy(value)
                T01_MOD.validate_severity_matrix(bad_matrix)
            elif neg_case["target"] == "dossier":
                bad_dossier = _build_negative_dossier(fixture, neg_case)
                T01_MOD.evaluate_incident_dossier(bad_dossier, fixture)
            else:
                raise AssertionError(f"Unknown negative target: {neg_case['target']!r}")

    assert exc_info.value.code is expected_code, neg_case["case_id"]
    assert exc_info.value.to_sanitized_dict()["details"] == {}


# --------------------------------------------------- additional fail-closed guards


def test_empty_timeline_and_naive_detected_at_fail_closed() -> None:
    fixture = _load_fixture()
    matrix = T01_MOD.validate_severity_matrix(fixture["severity_matrix"])
    classes = {c["incident_class"]: c for c in fixture["incident_classes"]}

    empty_tl = copy.deepcopy(_ST01_POSITIVE[0])
    empty_tl["timeline"] = []
    with pytest.raises(T01_MOD.IncidentPolicyError) as exc_empty:
        T01_MOD.validate_timeline_and_sla(
            empty_tl,
            severity_matrix=matrix,
            transitions=fixture["state_transitions"],
            incident_class_row=classes[empty_tl["incident_class"]],
        )
    assert exc_empty.value.code is T01_MOD.IncidentPolicyErrorCode.INVALID_TRANSITION

    naive_detected = copy.deepcopy(_ST01_POSITIVE[0])
    naive_detected["detected_at"] = "2026-12-04T08:00:00"
    with pytest.raises(T01_MOD.IncidentPolicyError) as exc_naive:
        T01_MOD.validate_timeline_and_sla(
            naive_detected,
            severity_matrix=matrix,
            transitions=fixture["state_transitions"],
            incident_class_row=classes[naive_detected["incident_class"]],
        )
    assert exc_naive.value.code is T01_MOD.IncidentPolicyErrorCode.INVALID_TIMESTAMP
