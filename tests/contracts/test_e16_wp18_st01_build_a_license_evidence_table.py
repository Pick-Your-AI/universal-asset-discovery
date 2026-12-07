"""Offline stdlib-only contract tests for UAD-E16-WP18-T01-ST01 (#1249).

Exercises every synthetic license-evidence scenario, doc-synced evidence table
entry, distribution-use boundary, and negative control in
``tests/fixtures/security/licenses.json`` and ``docs/security/licenses.md``
against the parent T01 module
(``docs/security/e16_wp18_record_compatibility_and_unresolved_license_inta.py``).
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
    ROOT / "docs" / "security" / "e16_wp18_record_compatibility_and_unresolved_license_inta.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp18_record_compatibility_and_unresolved_license_inta.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "licenses.json"
DOC_PATH = ROOT / "docs" / "security" / "licenses.md"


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


T01_MOD = _load_module("uad_e16_wp18_t01_license_intake", PARENT_MODULE_PATH)
T01_TESTS = _load_module("uad_e16_wp18_t01_license_intake_tests", PARENT_TEST_PATH)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)


def _load_spec() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _parse_st01_matrix_from_doc(markdown: str) -> list[dict[str, str]]:
    pattern = re.compile(
        r"<!--\s*BEGIN\s+st01-license-evidence-matrix\s*-->(.*?)<!--\s*END\s+st01-license-evidence-matrix\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown)
    assert match is not None, "missing st01-license-evidence-matrix marker block"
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
    return [
        {
            "case_id": cells[0],
            "kind": cells[1],
            "evidence_condition": cells[2],
            "distribution_use": cells[3],
            "decision_owner": cells[4],
            "concluded_status": cells[5],
            "release_gate_status": cells[6],
        }
        for cells in rows[1:]
    ]


def _scenario_by_id(spec: dict[str, Any], case_id: str) -> dict[str, Any]:
    for scenario in spec["st01_license_evidence_cases"]["evidence_scenarios"]:
        if scenario["case_id"] == case_id:
            return copy.deepcopy(scenario)
    raise KeyError(case_id)


def _apply_nested_override(target: dict[str, Any], dotted_key: str, value: Any) -> None:
    parts = dotted_key.split(".")
    cursor: dict[str, Any] = target
    for part in parts[:-1]:
        cursor = cursor[part]
    cursor[parts[-1]] = copy.deepcopy(value)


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

    spec = _load_spec()
    assert "UAD-E16-WP18-T01-ST01" in spec["issue_refs"]
    assert spec["synthetic_only"] is True
    assert spec["contains_real_pii_or_serials"] is False

    st01 = spec["st01_license_evidence_cases"]
    assert st01["issue"] == 1249
    assert st01["parent_issue"] == 1220
    assert st01["work_item"] == "UAD-E16-WP18-T01-ST01"
    assert st01["synthetic_only"] is True
    assert st01["contains_real_pii_or_serials"] is False

    # Existing parent T01 invariants remain intact.
    T01_TESTS.test_fixture_is_synthetic_and_free_of_forbidden_keys()
    T01_TESTS.test_doc_sync_evidence_table_compatibility_rules_and_transitions()
    T01_TESTS.test_evidence_table_covers_unknown_obsolete_and_conflicting_and_keeps_facts_separate()


def test_doc_sync_evidence_table_and_st01_scenario_matrix() -> None:
    spec = _load_spec()
    doc = _load_doc()

    assert "UAD-E16-WP18-T01-ST01" in doc
    assert "#1249" in doc
    assert "test_e16_wp18_st01_build_a_license_evidence_table.py" in doc

    # §2 license-evidence-table captures identity, expression, distribution_use, source, and decision_owner.
    doc_table = T01_MOD.parse_evidence_table_from_doc(doc)
    assert doc_table == spec["evidence_table"]
    for row in doc_table:
        assert row["component_id"]
        assert row["version"]
        assert row["platform"]
        assert row["declared_expression"]
        assert row["detected_expressions"]
        assert row["distribution_use"] in spec["distribution_uses"]
        assert row["source_ref"]
        assert row["decision_owner"] in spec["authorized_approver_roles"]
        assert row["concluded_expression"] == "unknown"
        assert row["release_gate_status"] == "hold"

    # §6 ST01 matrix matches st01_license_evidence_cases.evidence_scenarios 1:1.
    doc_matrix = _parse_st01_matrix_from_doc(doc)
    scenarios = spec["st01_license_evidence_cases"]["evidence_scenarios"]
    assert len(doc_matrix) == len(scenarios)
    for doc_row, scenario in zip(doc_matrix, scenarios, strict=True):
        record = scenario["record"]
        expected = scenario["expected"]
        assert doc_row == {
            "case_id": scenario["case_id"],
            "kind": scenario["kind"],
            "evidence_condition": expected["evidence_condition"],
            "distribution_use": record["distribution_use"],
            "decision_owner": record["decision_owner"],
            "concluded_status": expected["concluded_status"],
            "release_gate_status": expected["release_gate_status"],
        }


# --------------------------------------------------- ST01 evidence scenarios


_SPEC_SNAPSHOT = _load_spec()
_ST01_SCENARIOS = _SPEC_SNAPSHOT["st01_license_evidence_cases"]["evidence_scenarios"]
_ST01_NEGATIVE_CONTROLS = _SPEC_SNAPSHOT["st01_license_evidence_cases"]["negative_controls"]


def test_st01_scenarios_cover_all_compatibility_conditions_and_distribution_uses() -> None:
    spec = _load_spec()
    expected_conditions = {rule["evidence_condition"] for rule in spec["compatibility_rules"]}
    covered_conditions = {
        s["expected"]["evidence_condition"] for s in spec["st01_license_evidence_cases"]["evidence_scenarios"]
    }
    assert expected_conditions == covered_conditions

    expected_uses = set(spec["distribution_uses"])
    covered_uses = {
        s["record"]["distribution_use"] for s in spec["st01_license_evidence_cases"]["evidence_scenarios"]
    }
    assert expected_uses == covered_uses


@pytest.mark.parametrize("scenario", _ST01_SCENARIOS, ids=[s["case_id"] for s in _ST01_SCENARIOS])
def test_st01_license_evidence_scenarios(scenario: dict[str, Any]) -> None:
    spec = _load_spec()
    store = T01_MOD.InMemoryLicenseIntakeStore(spec)
    record = copy.deepcopy(scenario["record"])
    expected = scenario["expected"]
    rules_by_cond = {r["evidence_condition"]: r for r in spec["compatibility_rules"]}

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        stored = store.ingest(record)
        verdict = store.evaluate_release_gate(
            record["evidence_id"], evaluation_time_utc="2026-06-02T00:00:00Z"
        )

    assert stored["source_collection"] == "software_catalog", scenario["case_id"]
    assert stored["component_id"] == record["component_id"], scenario["case_id"]
    assert stored["version"] == record["version"], scenario["case_id"]
    assert stored["platform"] == record["platform"], scenario["case_id"]
    assert stored["distribution_use"] == record["distribution_use"], scenario["case_id"]
    assert stored["decision_owner"] == record["decision_owner"], scenario["case_id"]
    assert stored["source_lineage"] == record["source_lineage"], scenario["case_id"]
    assert stored["declared_license"] == record["declared_license"], scenario["case_id"]
    assert stored["detected_license"] == record["detected_license"], scenario["case_id"]

    assert stored["evidence_condition"] == expected["evidence_condition"], scenario["case_id"]
    assert stored["concluded_license"]["status"] == expected["concluded_status"], scenario["case_id"]
    assert stored["concluded_license"]["expression"] is None, scenario["case_id"]
    assert stored["approval_state"] == expected["approval_state"], scenario["case_id"]
    assert stored["release_gate_status"] == expected["release_gate_status"], scenario["case_id"]
    assert stored["compute_opt_in_required"] is expected["compute_opt_in_required"], scenario["case_id"]
    assert set(expected["required_unverified_fields"]) <= set(stored["unverified_fields"])

    rule = rules_by_cond[stored["evidence_condition"]]
    assert rule["auto_clear_allowed"] is False
    assert rule["requires_authorized_approval"] is True

    assert verdict.cleared is expected["gate_cleared"], scenario["case_id"]
    assert verdict.gate_status == expected["release_gate_status"], scenario["case_id"]
    assert verdict.reason_code == expected["gate_reason_code"], scenario["case_id"]
    assert verdict.catalog_fact_preserved is True


# --------------------------------------------------- ST01 negative controls


@pytest.mark.parametrize(
    "control", _ST01_NEGATIVE_CONTROLS, ids=[c["case_id"] for c in _ST01_NEGATIVE_CONTROLS]
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    spec = _load_spec()
    store = T01_MOD.InMemoryLicenseIntakeStore(spec)
    payload = _scenario_by_id(spec, control["base_scenario_id"])["record"]
    for key, value in control.get("overrides", {}).items():
        payload[key] = copy.deepcopy(value)
    for dotted_key, value in control.get("nested_overrides", {}).items():
        _apply_nested_override(payload, dotted_key, value)

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
        pytest.raises(T01_MOD.LicenseIntakeError) as exc_info,
    ):
        store.ingest(payload)

    assert exc_info.value.code.value == control["expected_error_code"], control["case_id"]
    sanitized = exc_info.value.to_sanitized_dict()
    assert sanitized["code"] == control["expected_error_code"]
    assert sanitized["details"] == {}


def test_catalog_facts_and_conclusions_remain_separate_from_redistribution_permission() -> None:
    spec = _load_spec()
    store = T01_MOD.InMemoryLicenseIntakeStore(spec)
    perm_record = _scenario_by_id(spec, "st01_permissive_fact_stays_held")["record"]
    stored = store.ingest(perm_record)
    assert stored["declared_license"]["expression"] == "MIT"
    assert stored["detected_license"]["expressions"] == ["MIT"]
    assert stored["release_gate_status"] == "hold"

    # Recording a human compliance conclusion preserves declared/detected facts unchanged
    # and still does not grant redistribution permission until an authorized approver clears it.
    concluded = store.record_conclusion(
        perm_record["evidence_id"],
        concluded_expression="MIT",
        reviewer_id="officer-synth-01",
        reviewer_role="license_compliance_officer",
        concluded_at="2026-06-01T11:30:00Z",
    )
    assert concluded["declared_license"] == perm_record["declared_license"]
    assert concluded["detected_license"] == perm_record["detected_license"]
    assert concluded["concluded_license"]["expression"] == "MIT"
    assert concluded["concluded_license"]["status"] == "concluded"
    assert concluded["release_gate_status"] == "hold"

    verdict = store.evaluate_release_gate(
        perm_record["evidence_id"], evaluation_time_utc="2026-06-02T00:00:00Z"
    )
    assert verdict.cleared is False
    assert verdict.gate_status == "hold"
    assert verdict.reason_code == "approval_not_cleared"
    assert verdict.catalog_fact_preserved is True


def test_forbidden_secret_keys_and_negative_gate_cases_fail_closed() -> None:
    spec = _load_spec()
    store = T01_MOD.InMemoryLicenseIntakeStore(spec)

    for secret_key in sorted(T01_MOD.FORBIDDEN_SECRET_KEYS):
        payload = _scenario_by_id(spec, "st01_permissive_fact_stays_held")["record"]
        payload["evidence_id"] = f"lic-synth-st01-sec-{secret_key}"
        payload["source_lineage"][secret_key] = "synthetic-placeholder-test-value"
        with pytest.raises(T01_MOD.LicenseIntakeError) as exc_info:
            store.ingest(payload)
        assert exc_info.value.code is T01_MOD.LicenseErrorCode.FORBIDDEN_PAYLOAD_FIELD

    for case in spec["negative_gate_cases"]:
        verdict = store.evaluate_release_gate(
            case["entry"], evaluation_time_utc=case["evaluation_time_utc"]
        )
        assert verdict.cleared is case["expected_cleared"], case["case_id"]
        assert verdict.gate_status == case["expected_gate_status"], case["case_id"]
        assert verdict.reason_code == case["expected_reason_code"], case["case_id"]
