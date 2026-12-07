"""Offline contract tests for UAD-E12-WP18-T01-ST01 (#937): data quality validation.

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e12/quality/rules/`` against the parent T01 module
(``services/ingest/quality/rules/quality_rules.py``). Python 3.12+ stdlib only,
100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "quality" / "rules"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
QUALITY_RULES_PATH = ROOT / "services" / "ingest" / "quality" / "rules" / "quality_rules.py"
PARENT_FIXTURE_PATH = ROOT / "services" / "ingest" / "quality" / "rules" / "quality-rules-fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-18-quality-rules.md"
ENVELOPE_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_module(path: Path, name: str):
    """Load a module via spec_from_file_location with sys.modules registered first."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


qr = _load_module(QUALITY_RULES_PATH, "e12_wp18_st01_quality_rules")

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 937
        assert data["work_item"] == "UAD-E12-WP18-T01-ST01"
        assert data["parent_work_item"] == "UAD-E12-WP18-T01"
        assert data["contract_version"] == "1.0.0"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    required_categories = {
        "golden_report",
        "state_separation",
        "missing_times",
        "unit_conflicts",
        "threshold_policy",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["case_id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)


def test_contract_and_schema_alignment() -> None:
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "publish_report" in contract_doc
    assert "below_threshold" in contract_doc
    assert "evidence_dropped" in contract_doc
    assert "missing_times" in contract_doc
    assert "unit_conflicts" in contract_doc
    assert "unresolved_conflicts" in contract_doc

    envelope_schema = json.loads(ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert tuple(envelope_schema["required"]) == qr.REQUIRED_FIELDS


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_quality_rules_fixture_cases(case: dict) -> None:
    observations = copy.deepcopy(case["observations"])
    before = copy.deepcopy(observations)
    thresholds = case["thresholds"]

    report = qr.publish_report(
        observations,
        completeness_threshold=thresholds["completeness_threshold"],
        validity_threshold=thresholds["validity_threshold"],
        consistency_threshold=thresholds["consistency_threshold"],
    )

    assert report == case["expected"], case["case_id"]
    assert observations == before, f"{case['case_id']}: input observations were mutated"
    for bucket in report["by_source_version"].values():
        assert bucket["evidence_dropped"] == 0


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_quality_rules_negative_controls(control: dict) -> None:
    op = control["operation"]
    expected = control["expected"]

    if op == "immutability_check":
        observations = copy.deepcopy(control["observations"])
        before = copy.deepcopy(observations)
        thresholds = control["thresholds"]
        report = qr.publish_report(
            observations,
            completeness_threshold=thresholds["completeness_threshold"],
            validity_threshold=thresholds["validity_threshold"],
            consistency_threshold=thresholds["consistency_threshold"],
        )
        assert expected["must_not_mutate_input"] is True
        assert observations == before
        assert [obs["observed_at"] for obs in observations] == expected["observed_at_must_remain"]
        assert [obs["normalized_value"][0]["unit"] for obs in observations] == expected["units_must_remain"]
        assert [obs["quality"]["state"] for obs in observations] == expected["quality_states_must_remain"]
        assert report["total_observations"] == len(observations)

    elif op == "strict_threshold_no_drop":
        observations = copy.deepcopy(control["observations"])
        thresholds = control["thresholds"]
        report = qr.publish_report(
            observations,
            completeness_threshold=thresholds["completeness_threshold"],
            validity_threshold=thresholds["validity_threshold"],
            consistency_threshold=thresholds["consistency_threshold"],
        )
        bucket = report["by_source_version"][expected["bucket"]]
        assert report["total_observations"] == expected["total_observations"]
        assert bucket["below_threshold"] is expected["below_threshold"]
        assert bucket["evidence_dropped"] == expected["evidence_dropped"]
        assert bucket["observation_count"] == expected["observation_count"]
        assert bucket["missing_count"] == expected["missing_count"]
        assert bucket["unknown_count"] == expected["unknown_count"]
        assert bucket["unresolved_conflicts"] == expected["unresolved_conflicts"]

    elif op == "state_separation_check":
        observations = copy.deepcopy(control["observations"])
        report = qr.publish_report(observations)
        bucket = report["by_source_version"][expected["bucket"]]
        for key in (
            "observation_count",
            "missing_count",
            "unknown_count",
            "invalid_count",
            "complete",
            "valid",
            "missing_times",
            "evidence_dropped",
        ):
            assert bucket[key] == expected[key], f"{control['control_id']} {key}"
        assert bucket["missing_count"] > 0
        assert bucket["unknown_count"] > 0
        assert bucket["invalid_count"] > 0

    elif op == "timestamp_validation_control":
        for bad_ts in control["bad_timestamps"]:
            obs = copy.deepcopy(control["base_observation"])
            obs["observed_at"] = bad_ts
            before = copy.deepcopy(obs)
            report = qr.publish_report([obs])
            bucket = report["by_source_version"][expected["bucket"]]
            assert bucket["valid"] == expected["valid"], f"bad_ts={bad_ts!r}"
            assert bucket["invalid_count"] == expected["invalid_count"], f"bad_ts={bad_ts!r}"
            assert bucket["missing_times"] == expected["missing_times"], f"bad_ts={bad_ts!r}"
            assert bucket["unknown_count"] == expected["unknown_count"], f"bad_ts={bad_ts!r}"
            assert bucket["evidence_dropped"] == expected["evidence_dropped"]
            assert obs == before

    elif op == "cross_bucket_isolation":
        observations = copy.deepcopy(control["observations"])
        report = qr.publish_report(observations)
        assert list(report["by_source_version"]) == expected["buckets"]
        for bucket_key in expected["buckets"]:
            bucket = report["by_source_version"][bucket_key]
            assert bucket["unit_conflicts"] == expected["unit_conflicts_per_bucket"]
            assert bucket["consistent"] == expected["consistent_per_bucket"]
            assert bucket["below_threshold"] is expected["below_threshold_per_bucket"]

    elif op == "conflict_state_isolation":
        observations = copy.deepcopy(control["observations"])
        report = qr.publish_report(observations)
        bucket = report["by_source_version"][expected["bucket"]]
        assert bucket["observation_count"] == expected["observation_count"]
        assert bucket["unresolved_conflicts"] == expected["unresolved_conflicts"]
        assert bucket["consistent"] == expected["consistent"]
        assert bucket["below_threshold"] is expected["below_threshold"]
        assert bucket["evidence_dropped"] == expected["evidence_dropped"]

    elif op == "order_invariance":
        forward = copy.deepcopy(control["observations"])
        reversed_obs = list(reversed(copy.deepcopy(control["observations"])))
        report_forward = qr.publish_report(forward)
        report_reversed = qr.publish_report(reversed_obs)
        assert expected["must_be_order_invariant"] is True
        assert report_forward == report_reversed
        assert list(report_forward["by_source_version"]) == expected["sorted_bucket_keys"]

    elif op == "collector_version_validation":
        for bad_version in control["bad_collector_versions"]:
            obs = copy.deepcopy(control["base_observation"])
            obs["collector_version"] = bad_version
            report = qr.publish_report([obs])
            assert len(report["by_source_version"]) == 1
            bucket = next(iter(report["by_source_version"].values()))
            for key, value in expected.items():
                assert bucket[key] == value, f"bad_version={bad_version!r} {key}"

    else:
        pytest.fail(f"Unhandled negative control operation: {op}")


def test_parent_golden_fixture_parity() -> None:
    parent_fixture = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
    report = qr.publish_report(parent_fixture["observations"])
    assert report["contract_version"] == parent_fixture["contract_version"]
    assert report["total_observations"] == len(parent_fixture["observations"])
    bucket = report["by_source_version"]["boinc/1.0.0"]
    for key, value in parent_fixture["expected"]["boinc/1.0.0"].items():
        assert bucket[key] == value
