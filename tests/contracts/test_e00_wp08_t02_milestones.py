"""Offline contract tests for UAD-E00-WP08-T02 (#165) and ST01 (#200).

Validates synthetic milestone acceptance evidence in
tests/fixtures/planning/e00/milestones.json against the parent T01 milestone
contract module (docs/planning/e00/test_e00_milestones.py) and
docs/planning/e00/milestones.md:
- Phase scope mapping (BOINC/FAH -> P1, Fleet/osquery -> P2, unified model -> P3,
  extended collectors -> P4), unset dates, no issue assignments, unique keys.
- Gate refusal when P2 is opened without accepted passive P1 evidence
  (gate_passive_p1_evidence_missing), even when unrelated exits are present.
- Gate refusal when phase keys or required fields are missing (missing_phase_key).
- Sequential P1 -> P4 exit-evidence gating and non-live boundary reporting for
  unsupported platforms/permissions.
- Three-collections isolation, passive-only defaults, and zero credentials or
  real device/user telemetry.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e00" / "milestones.json"
PARENT_DOC_PATH = ROOT / "docs" / "planning" / "e00" / "milestones.md"
PARENT_MODULE_PATH = ROOT / "docs" / "planning" / "e00" / "test_e00_milestones.py"


def _load_parent_module():
    """Load parent T01 milestone contract module via importlib."""
    spec = importlib.util.spec_from_file_location(
        "e00_wp08_t01_milestones_contract",
        PARENT_MODULE_PATH,
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


parent = _load_parent_module()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _build_registry(case_input: dict):
    """Build a MilestoneRegistry from fixture baseline_rows and case overrides."""
    omit = set(case_input.get("omit_phases", ()))
    overrides = case_input.get("row_overrides", {})
    rows = []
    for raw_row in FIXTURE["baseline_rows"]:
        phase = raw_row["phase"]
        if phase in omit:
            continue
        merged = {**raw_row, **overrides.get(phase, {})}
        rows.append(
            parent.MilestoneRow(
                phase=merged["phase"],
                milestone_key=merged["milestone_key"],
                scope=merged["scope"],
                entry_evidence=merged["entry_evidence"],
                exit_evidence=merged["exit_evidence"],
                dates=merged["dates"],
            )
        )
    return parent.MilestoneRegistry(
        rows=rows,
        accepted_exits=set(case_input.get("accepted_exits", ())),
    )


def test_fixture_metadata_and_architectural_constraints() -> None:
    assert FIXTURE["fixture_id"] == "milestones.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E00-WP08-T02"
    assert FIXTURE["issue"] == 165
    assert FIXTURE["parent_contract"] == "docs/planning/e00/milestones.md"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_live_operations"] is False
    assert FIXTURE["contains_credentials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_default"] is False
    assert FIXTURE["collection_isolation"] == {
        "unit_records_schema": "user_data",
        "catalog_schemas": ["hardware_catalog", "software_catalog"],
    }


def test_fixture_contains_zero_secrets_dates_or_issue_assignments() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "BEGIN " not in raw
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
    assert not re.search(r"20\d{2}-\d{2}-\d{2}", raw)

    for row in FIXTURE["baseline_rows"]:
        assert row["dates"] == "unset"
        for val in (row["milestone_key"], row["scope"], row["entry_evidence"], row["exit_evidence"], row["dates"]):
            assert not re.search(r"#\d+", val), f"{row['phase']} contains issue assignment"


def test_baseline_rows_match_parent_markdown_manifest() -> None:
    doc_registry = parent.load_registry()
    baseline = FIXTURE["baseline_rows"]
    assert [row["phase"] for row in baseline] == list(parent.PHASE_ORDER)
    assert len(baseline) == len(doc_registry.rows)

    keys = [row["milestone_key"] for row in baseline]
    assert len(keys) == len(set(keys))

    for raw_row, doc_row in zip(baseline, doc_registry.rows, strict=True):
        assert raw_row["phase"] == doc_row.phase
        assert raw_row["milestone_key"] == doc_row.milestone_key
        assert raw_row["entry_evidence"] == doc_row.entry_evidence
        assert raw_row["exit_evidence"] == doc_row.exit_evidence
        assert raw_row["dates"] == doc_row.dates == "unset"
        for needle in parent.PHASE_SCOPE_NEEDLES[raw_row["phase"]]:
            assert needle.lower() in raw_row["scope"].lower()
            assert needle.lower() in doc_row.scope.lower()


def test_cases_cover_positive_negative_and_boundary_kinds_with_separate_records() -> None:
    cases = FIXTURE["cases"]
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids))

    kinds = {c["kind"] for c in cases}
    assert kinds == {"positive", "negative", "boundary"}

    for case in cases:
        assert set(("case_id", "kind", "description", "input", "expected", "observed")) <= case.keys()
        assert case["input"]["live_operations"] is False
        assert case["observed"]["status"] != "live_pass"


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["case_id"])
def test_every_fixture_case_matches_parent_gate_contract(case: dict) -> None:
    registry = _build_registry(case["input"])
    actual = registry.open_gate(case["input"]["target_phase"])

    expected = case["expected"]
    observed = case["observed"]

    assert actual["disposition"] == expected["disposition"] == observed["disposition"]
    assert actual["reason"] == expected["reason"] == observed["reason"]
    if "phase" in expected:
        assert actual.get("phase") == expected["phase"] == observed.get("phase")


def test_p2_rejected_without_accepted_passive_p1_evidence() -> None:
    p2_refusals = [
        c for c in FIXTURE["cases"]
        if c["kind"] == "negative"
        and c["input"]["target_phase"] == "P2"
        and c["expected"]["reason"] == "gate_passive_p1_evidence_missing"
    ]
    assert len(p2_refusals) >= 2
    for case in p2_refusals:
        result = _build_registry(case["input"]).open_gate("P2")
        assert result == {"disposition": "refused", "reason": "gate_passive_p1_evidence_missing"}


def test_missing_phase_keys_and_empty_fields_rejected() -> None:
    missing_key_cases = [
        c for c in FIXTURE["cases"]
        if c["expected"]["reason"] == "missing_phase_key"
    ]
    assert len(missing_key_cases) >= 4
    for case in missing_key_cases:
        result = _build_registry(case["input"]).open_gate(case["input"]["target_phase"])
        assert result == {"disposition": "refused", "reason": "missing_phase_key"}


def test_boundary_unsupported_platforms_and_permissions_not_claimed_as_live_pass() -> None:
    boundary = next(
        c for c in FIXTURE["cases"]
        if c["case_id"] == "MS-13-BND-UNSUPPORTED-PLATFORMS-AND-PERMISSIONS-NOT-LIVE-PASS"
    )
    assert boundary["input"]["unsupported_platforms"]
    assert boundary["input"]["missing_permissions"]
    assert boundary["input"]["compute_opt_in"] is False
    assert boundary["input"]["passive_discovery_only"] is True
    assert boundary["expected"]["live_pass_claimed"] is False
    assert boundary["expected"]["unsupported_platforms_status"] == "not_run"
    assert boundary["expected"]["missing_permissions_status"] == "blocked_without_opt_in"
    assert boundary["observed"] == {
        **boundary["observed"],
        "live_pass_claimed": False,
        "unsupported_platforms_status": "not_run",
        "missing_permissions_status": "blocked_without_opt_in",
    }
    assert _build_registry(boundary["input"]).open_gate("P4") == {
        "disposition": "accepted",
        "reason": "ok",
        "phase": "P4",
    }


def test_parent_doc_exists_and_local_mutations_do_not_leak() -> None:
    assert PARENT_DOC_PATH.is_file()
    snapshot = copy.deepcopy(FIXTURE)
    registry = _build_registry(snapshot["cases"][0]["input"])
    registry.rows.pop()
    assert len(FIXTURE["baseline_rows"]) == 4
