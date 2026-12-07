"""Offline ST01 contract tests for the fixture-grade policy oracle (UAD-E18-WP01-T01-ST01, #1365).

Exercises the parent T01 policy oracle module (`tests/unit/test_quality_policy_oracle.py`)
and `docs/quality/strategy.md` against the synthetic ST01 policy fixture scenarios and
negative controls in `tests/fixtures/quality/e18-wp01-st01-policy-oracle.json`:
  - Complete vs. partial vs. not_run fixture coverage definitions and rules.
  - Requiring both non-empty `reason` and non-empty `next_action` when `coverage == "not_run"`
    or `status == "not_run"`.
  - Policy fixture with three invalid records fails (`passed is False`, 3 violations) and
    valid mixed-coverage policy fixture passes (`passed is True`, 0 violations).
  - Full negative-control suite covering missing/unknown owner, invalid tier/grade/disposition,
    stale/negative/bool evidence age, emulator-labeled-native, unsupported-marked-as-pass,
    and missing `reason` / `next_action` on `not_run`.
  - Preserving `docs/quality/strategy.md` contract integrity and pinned release digest,
    synthetic-only fixture hygiene, and `6A` / source / platform / invariant matrix mapping.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_ORACLE_PATH = ROOT / "tests" / "unit" / "test_quality_policy_oracle.py"
STRATEGY_PATH = ROOT / "docs" / "quality" / "strategy.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "quality" / "e18-wp01-st01-policy-oracle.json"
PINNED_STRATEGY_SHA256 = (
    "sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6"
)


def _load_parent_oracle():
    name = "test_quality_policy_oracle"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, PARENT_ORACLE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_ORACLE = _load_parent_oracle()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 1. Deliverables, strategy contract alignment, and synthetic-only invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_strategy_contract_and_synthetic_hygiene() -> None:
    assert STRATEGY_PATH.is_file(), STRATEGY_PATH
    assert PARENT_ORACLE_PATH.is_file(), PARENT_ORACLE_PATH
    assert FIXTURE_PATH.is_file(), FIXTURE_PATH
    assert not (ROOT / "db").exists()

    strategy_digest = "sha256:" + hashlib.sha256(STRATEGY_PATH.read_bytes()).hexdigest()
    assert strategy_digest == PINNED_STRATEGY_SHA256

    assert FIXTURE["work_item"] == "UAD-E18-WP01-T01-ST01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP01-T01"
    assert FIXTURE["issue"] == 1365
    assert FIXTURE["parent_issue"] == 1343
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False

    strategy_text = _ORACLE.load_strategy_text()
    lower = strategy_text.lower()
    assert '`"complete"` | `"partial"` | `"not_run"`' in strategy_text
    assert "not_run_missing_reason" in strategy_text
    assert "not_run_missing_next_action" in strategy_text
    assert "mixed-coverage suite" in lower
    assert "unsupported_marked_as_pass" in strategy_text
    assert "emulator_labeled_native" in strategy_text
    assert re.search(r"ai checks cannot move state", lower)


# ---------------------------------------------------------------------------
# 2. Primary acceptance criterion: 3 invalid records fail; mixed-coverage passes
# ---------------------------------------------------------------------------


def test_st01_three_invalid_records_fixture_fails_with_exact_violations() -> None:
    suite = FIXTURE["invalid_three_record_suite"]
    records = suite["records"]
    assert len(records) == 3

    max_age = FIXTURE["max_evidence_age_days"]
    result = _ORACLE.evaluate_policy_suite(records, max_age_days=max_age)
    assert result["passed"] is suite["expected_passed"] is False
    assert len(result["violations"]) == suite["expected_violation_count"] == 3

    for idx, (rec, violation) in enumerate(zip(records, result["violations"])):
        assert violation["index"] == idx
        assert violation["id"] == rec["id"]
        assert violation["errors"] == rec["expected_errors"]
        assert _ORACLE.evaluate_policy_record(rec, max_age_days=max_age) == rec["expected_errors"]


def test_st01_valid_mixed_coverage_fixture_passes() -> None:
    suite = FIXTURE["valid_mixed_coverage_suite"]
    records = suite["records"]
    coverages = {rec["coverage"] for rec in records}
    assert {"complete", "partial", "not_run"} <= coverages

    statuses = {rec["status"] for rec in records}
    assert {"pass", "not_run", "unsupported"} <= statuses

    for rec in records:
        assert rec.get("passive_only") is True
        assert rec.get("compute_opt_in_granted") is False
        assert rec.get("collection_scope") in {"user_data", "hardware_catalog", "software_catalog"}

    max_age = FIXTURE["max_evidence_age_days"]
    result = _ORACLE.evaluate_policy_suite(records, max_age_days=max_age)
    assert result["passed"] is suite["expected_passed"] is True
    assert result["violations"] == []


# ---------------------------------------------------------------------------
# 3. Complete vs. partial vs. not_run coverage scenarios and matrix integration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["valid_coverage_cases"],
    ids=[c["id"] for c in FIXTURE["valid_coverage_cases"]],
)
def test_st01_valid_coverage_scenarios_pass(case: dict) -> None:
    max_age = FIXTURE["max_evidence_age_days"]
    assert _ORACLE.evaluate_policy_record(case, max_age_days=max_age) == []


def test_st01_policy_matrix_gates_support_complete_partial_and_explicit_not_run() -> None:
    matrix = _ORACLE.load_policy_matrix()
    max_age = matrix["max_evidence_age_days"]
    assert max_age == FIXTURE["max_evidence_age_days"]

    for gate in matrix["gates"]:
        env = "approved-native-host" if gate["evidence_grade"] == "approved-native" else gate["evidence_grade"]
        for coverage in ("complete", "partial"):
            rec = {
                **gate,
                "actual_environment": env,
                "evidence_age_days": 0,
                "coverage": coverage,
                "status": "pass",
            }
            assert _ORACLE.evaluate_policy_record(rec, max_age_days=max_age) == []

        not_run_rec = {
            **gate,
            "actual_environment": env,
            "evidence_age_days": 0,
            "coverage": "not_run",
            "status": "not_run",
            "reason": f"Synthetic placeholder: {gate['id']} deferred in offline CI run",
            "next_action": f"Execute {gate['id']} under {gate['tier']} gate owner {gate['owner']}",
        }
        assert _ORACLE.evaluate_policy_record(not_run_rec, max_age_days=max_age) == []


# ---------------------------------------------------------------------------
# 4. Negative controls (individual records and fail-closed mixed suite)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    FIXTURE["negative_controls"],
    ids=[nc["id"] for nc in FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_with_expected_errors(control: dict) -> None:
    max_age = FIXTURE["max_evidence_age_days"]
    errors = _ORACLE.evaluate_policy_record(control["record"], max_age_days=max_age)
    assert errors == control["expected_errors"]


def test_st01_mixed_suite_fails_closed_when_single_not_run_lacks_next_action() -> None:
    valid_records = list(FIXTURE["valid_mixed_coverage_suite"]["records"])
    bad_not_run = dict(FIXTURE["negative_controls"][11]["record"])
    assert bad_not_run["id"] == "SYNTHETIC-NC-12-REC"

    mixed = valid_records[:2] + [bad_not_run]
    result = _ORACLE.evaluate_policy_suite(mixed, max_age_days=FIXTURE["max_evidence_age_days"])
    assert result["passed"] is False
    assert len(result["violations"]) == 1
    assert result["violations"][0]["index"] == 2
    assert result["violations"][0]["id"] == "SYNTHETIC-NC-12-REC"
    assert result["violations"][0]["errors"] == ["not_run_missing_next_action"]
