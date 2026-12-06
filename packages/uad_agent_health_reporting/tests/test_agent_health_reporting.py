"""Tests for packages/uad_agent_health_reporting/.

Covers UAD-E03-WP15-T01 (#342): minimized local health states (collector running, last
success, backlog, error taxonomy), redaction checked with seeded sentinels, no permission
versus no assets, degraded modes and fail-closed input. Table-driven over
tests/fixtures/planning/e03/agent-health-reporting.json.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

import uad_agent_health_reporting.agent_health_reporting as ahr
from uad_agent_health_reporting import (
    COLLECTOR_FIELDS,
    REPORT_FIELDS,
    HealthReportError,
    build_health_report,
    export_status,
    sentinels_found,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-health-reporting.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CONFIG = FIXTURE["config"]
SENTINELS = FIXTURE["sentinels"]
VALID = [c for c in FIXTURE["cases"] if "input" in c]
INVALID = [c for c in FIXTURE["cases"] if "invalid_inputs" in c]


def _mismatches(case: dict) -> list[str]:
    report = build_health_report(copy.deepcopy(case["input"]), CONFIG)
    expected = case["expected"]
    bad = [f"{k}={report[k]!r}" for k in ("mode", "degraded_reasons", "unregistered_collectors", "generated_at")
           if k in expected and report[k] != expected[k]]
    by_id = {c["collector_id"]: c for c in report["collectors"]}
    for collector_id, fields in expected["collectors"].items():
        if collector_id not in by_id:
            bad.append(f"{collector_id} missing")
            continue
        bad += [f"{collector_id}.{k}={by_id[collector_id][k]!r}" for k, v in fields.items() if by_id[collector_id][k] != v]
    if sentinels_found(export_status(report), SENTINELS):
        bad.append("sentinel in export")
    return bad


@pytest.mark.parametrize("case", VALID, ids=[c["case_id"] for c in VALID])
def test_fixture_case(case):
    assert _mismatches(case) == []


@pytest.mark.parametrize("case", INVALID, ids=[c["case_id"] for c in INVALID])
def test_invalid_input_fails_closed(case):
    for raw in case["invalid_inputs"]:
        with pytest.raises(HealthReportError):
            build_health_report(copy.deepcopy(raw), CONFIG)


def test_every_case_names_description_expected_and_disposition():
    for case in FIXTURE["cases"]:
        assert case["description"] and case["expected"] and case["disposition"], case["case_id"]


def test_sentinels_are_seeded_in_the_inputs():
    # The redaction check is only meaningful if the sentinels really are in the raw input.
    raw = json.dumps([c["input"] for c in VALID])
    assert all(s in raw for s in SENTINELS)


def test_export_holds_only_allowlisted_fields():
    for case in VALID:
        exported = json.loads(export_status(build_health_report(copy.deepcopy(case["input"]), CONFIG)))
        assert set(exported) == set(REPORT_FIELDS)
        assert all(set(c) == set(COLLECTOR_FIELDS) for c in exported["collectors"])


def test_export_refuses_an_extra_field():
    report = build_health_report(copy.deepcopy(VALID[0]["input"]), CONFIG)
    report["collectors"][0]["hostname"] = SENTINELS[0]
    with pytest.raises(HealthReportError):
        export_status(report)


def test_no_permission_is_never_zero_assets():
    case = next(c for c in VALID if c["case_id"] == "ah-02-no-permission-vs-no-assets")
    by_id = {c["collector_id"]: c for c in build_health_report(copy.deepcopy(case["input"]), CONFIG)["collectors"]}
    assert (by_id["gpu"]["outcome"], by_id["gpu"]["asset_count"]) == ("no_permission", None)
    assert (by_id["usb"]["outcome"], by_id["usb"]["asset_count"]) == ("no_assets", 0)


def test_report_is_deterministic():
    for case in VALID:
        first = export_status(build_health_report(copy.deepcopy(case["input"]), CONFIG))
        assert first == export_status(build_health_report(copy.deepcopy(case["input"]), CONFIG))


class TestNegativeControls:
    """Weakened implementations must fail the fixture."""

    def _any_case_fails(self):
        return any(_mismatches(case) for case in VALID)

    def test_copying_error_messages_is_caught(self, monkeypatch):
        original = ahr._collector

        def leaky(raw, now, config):
            result = original(raw, now, config)
            result["errors"] = {e.get("message", ""): 1 for e in raw.get("errors", [])} or result["errors"]
            return result
        monkeypatch.setattr(ahr, "_collector", leaky)
        assert self._any_case_fails()

    def test_permission_denied_as_zero_assets_is_caught(self, monkeypatch):
        monkeypatch.setattr(ahr, "_outcome", lambda raw, errors: ("no_assets", 0) if errors.get("permission_denied")
                            else ("assets_found" if raw.get("asset_count") else "no_assets", raw.get("asset_count")))
        assert self._any_case_fails()

    def test_keeping_unregistered_collectors_is_caught(self, monkeypatch):
        monkeypatch.setitem(CONFIG, "registered_collectors", CONFIG["registered_collectors"] + SENTINELS)
        assert self._any_case_fails()
