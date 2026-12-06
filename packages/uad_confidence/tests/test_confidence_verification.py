"""Tests for the confidence and verification contract (UAD-E02-WP16-T01).

Standard library only; compatible with Python 3.12+. The package is imported
by dotted name (pytest runs with PYTHONPATH=packages).
"""

from __future__ import annotations

from pathlib import Path

from uad_confidence.confidence_model import (
    CALIBRATION_OWNER_BY_TIER,
    TIERS,
    VERIFICATION_STATE_BY_TIER,
    apply,
    assess_field,
    run_fixture,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_confidence").is_dir(), "repo root resolution is off"

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e02" / "confidence.json"


def test_fixture_replay_expectations() -> None:
    failures = run_fixture(FIXTURE_PATH)
    assert not failures, "\n".join(failures)


def test_no_evidence_can_never_become_verified() -> None:
    result = assess_field("hw.family", [], [])
    assert result["disposition"] == "accepted"
    assessment = result["assessment"]
    assert assessment["tier"] == "unknown"
    assert assessment["verification_state"] == "unknown"
    assert assessment["verified_fields"] == []


def test_two_dependent_reports_do_not_count_as_independent() -> None:
    dependent_same_source = assess_field(
        "hw.pci_id",
        [
            {"evidence_id": "ev-spec-a", "source_id": "spec-syn", "kind": "public_spec"},
            {"evidence_id": "ev-conf-a", "source_id": "spec-syn", "kind": "independent_confirmation"},
        ],
        [],
    )["assessment"]
    assert dependent_same_source["tier"] == "public_spec"

    dependent_derived = assess_field(
        "hw.pci_id",
        [
            {"evidence_id": "ev-spec-b", "source_id": "spec-syn", "kind": "public_spec"},
            {"evidence_id": "ev-conf-b", "source_id": "aggregator-syn", "kind": "independent_confirmation", "derived_from": ["ev-spec-b"]},
        ],
        [],
    )["assessment"]
    assert dependent_derived["tier"] == "public_spec"

    independent = assess_field(
        "hw.pci_id",
        [
            {"evidence_id": "ev-spec-c", "source_id": "spec-syn", "kind": "public_spec"},
            {"evidence_id": "ev-conf-c", "source_id": "vendor-doc-syn", "kind": "independent_confirmation"},
        ],
        [],
    )["assessment"]
    assert independent["tier"] == "verified"


def test_claims_stay_distinct_from_verified_facts() -> None:
    result = assess_field(
        "sw.publisher",
        [
            {"evidence_id": "ev-spec-d", "source_id": "vendor-doc-syn", "kind": "public_spec"},
            {"evidence_id": "ev-conf-d", "source_id": "aggregator-syn", "kind": "independent_confirmation"},
        ],
        [
            {"claim_id": "clm-1", "field": "sw.publisher", "value": "claimed-name", "claim_origin": "submitted", "source_id": "vendor-portal-syn"}
        ],
    )["assessment"]
    assert result["verified_fields"] == ["sw.publisher"]
    assert len(result["unverified_claims"]) == 1
    assert result["unverified_claims"][0]["claim_origin"] == "submitted"


def test_derivation_is_deterministic() -> None:
    evidence = [
        {"evidence_id": "ev-spec-e", "source_id": "spec-syn", "kind": "public_spec", "field": "hw.pci_id"},
        {"evidence_id": "ev-conf-e", "source_id": "vendor-doc-syn", "kind": "independent_confirmation", "field": "hw.pci_id"},
    ]
    first = assess_field("hw.pci_id", evidence, [])
    second = assess_field("hw.pci_id", evidence, [])
    assert first == second


def test_tier_tables_are_consistent() -> None:
    assert len(TIERS) == 4
    for tier in TIERS:
        assert tier in VERIFICATION_STATE_BY_TIER
        assert tier in CALIBRATION_OWNER_BY_TIER
    assert CALIBRATION_OWNER_BY_TIER["unknown"] == "agent"
    assert CALIBRATION_OWNER_BY_TIER["verified"] == "data_architect"
    unknown_op = apply({"operation": "invent_probability"})
    assert unknown_op["disposition"] == "refused"
    assert unknown_op["reason"] == "unknown_operation"
