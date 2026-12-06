"""Tests for the evidence attribution contract (#975)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import evidence_attribution  # noqa: E402
from evidence_attribution import FORBIDDEN_FIELDS, build_attribution  # noqa: E402

FIXTURE_PATH = HERE / "evidence-attribution-fixtures.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert evidence_attribution.CONTRACT_VERSION == "1.0.0"


def test_each_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        summary = build_attribution(case["field"], case["claims"], now=fixture["now"])
        expected = case["expected"]

        if "value" in expected:
            assert summary["value"] == expected["value"], case["case_id"]
        if "confidence" in expected:
            assert summary["confidence"] == expected["confidence"], case["case_id"]
        if "preferred_claim_id" in expected:
            assert summary["policy_decision"]["preferred_claim_id"] == expected["preferred_claim_id"], case["case_id"]
        if "tie" in expected:
            assert summary["policy_decision"]["tie"] is expected["tie"], case["case_id"]
        if "source_count" in expected:
            assert len(summary["sources"]) == expected["source_count"], case["case_id"]
        if "raw_ref_status" in expected:
            assert summary["raw_ref_status"] == expected["raw_ref_status"], case["case_id"]
        if "withheld_fields" in expected:
            assert summary["withheld_fields"] == expected["withheld_fields"], case["case_id"]


def test_summary_includes_confidence_timestamps_and_policy_decision() -> None:
    fixture = _load_fixture()
    case = fixture["cases"][0]
    summary = build_attribution(case["field"], case["claims"], now=fixture["now"])

    assert summary["confidence"] == "public_spec"
    assert summary["timestamps"]["observed_at"] == "2026-01-01T00:00:00Z"
    assert summary["timestamps"]["ingested_at"] == "2026-01-01T00:00:01Z"
    assert summary["policy_decision"]["decided_by"] == "confidence_tier"


def test_withholds_forbidden_raw_fields() -> None:
    fixture = _load_fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == "catalog_visibility")
    summary = build_attribution(case["field"], case["claims"], now=fixture["now"])

    assert "serial_number" in summary["withheld_fields"]
    assert "serial_number" not in json.dumps(summary["sources"])
    assert summary["value"] == "GeForce RTX 3080"  # product fact still visible


def test_forbidden_fields_are_declared() -> None:
    assert "serial_number" in FORBIDDEN_FIELDS
    assert "raw_value" in FORBIDDEN_FIELDS
    assert "tenant_id" in FORBIDDEN_FIELDS
