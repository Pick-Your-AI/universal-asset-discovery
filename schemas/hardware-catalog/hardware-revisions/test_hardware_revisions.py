"""Tests for schemas/hardware-catalog/hardware-revisions/hardware_revisions.py.

Covers UAD-E08-WP07-T01: board/stepping/silicon revision tracking with
source scope, validity dates and uncertain mapping; parallel claims and
conflicting sources survive; no default revision is inferred from the first
observed unit; unit serials and user/tenant keys are never stored.
Table-driven over tests/fixtures/uad/hardware-catalog/hardware-revisions.json.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))

from hardware_revisions import (  # noqa: E402
    HardwareRevisionLedger,
    RevisionError,
    find_forbidden_keys,
    load_document,
    validate_document,
)

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "hardware-revisions.json"
)
SCHEMA_PATH = HERE / "hardware-revisions.schema.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _ledger(case: dict) -> HardwareRevisionLedger:
    ledger = HardwareRevisionLedger()
    for claim in case["revision_claims"]:
        ledger.add_claim(case["product_model"], claim)
    return ledger


def test_two_steppings_conflict_and_both_survive() -> None:
    case = next(c for c in CASES if c["case_id"] == "hr-01-two-steppings")
    ledger = _ledger(case)
    expected = case["expected"]
    assert ledger.revisions(case["product_model"], "stepping") == tuple(expected["revisions_stepping"])
    assert ledger.consensus_revision(case["product_model"], "stepping") is None
    assert len(ledger.claims(case["product_model"])) == 2
    document = ledger.to_document(case["product_model"])
    assert len(document["revision_claims"]) == 2


def test_unknown_suffix_is_uncertain_and_blocks_consensus() -> None:
    case = next(c for c in CASES if c["case_id"] == "hr-02-unknown-suffix")
    ledger = _ledger(case)
    expected = case["expected"]
    assert ledger.revisions(case["product_model"], "board") == tuple(expected["revisions_board"])
    assert ledger.consensus_revision(case["product_model"], "board") is None


def test_board_versus_silicon_scopes_are_independent() -> None:
    case = next(c for c in CASES if c["case_id"] == "hr-03-board-versus-silicon")
    ledger = _ledger(case)
    expected = case["expected"]
    assert ledger.revisions(case["product_model"], "board") == tuple(expected["revisions_board"])
    assert ledger.consensus_revision(case["product_model"], "board") == expected["consensus_board"]
    assert ledger.revisions(case["product_model"], "silicon") == tuple(expected["revisions_silicon"])
    assert ledger.consensus_revision(case["product_model"], "silicon") == expected["consensus_silicon"]
    assert len(ledger.claims(case["product_model"])) == 2


def test_source_correction_replaces_its_own_claim_only() -> None:
    case = next(c for c in CASES if c["case_id"] == "hr-04-source-correction")
    ledger = _ledger(case)
    ledger.add_claim(case["product_model"], case["correction"])
    expected = case["expected"]
    assert ledger.revisions(case["product_model"], "stepping") == tuple(expected["revisions_stepping"])
    assert ledger.consensus_revision(case["product_model"], "stepping") == expected["consensus_stepping"]
    assert len(ledger.claims(case["product_model"])) == expected["claim_count"]


def test_validity_window_includes_and_excludes() -> None:
    case = next(c for c in CASES if c["case_id"] == "hr-05-validity-window")
    ledger = _ledger(case)
    expected = case["expected"]
    inside = "2025-06-01"
    outside = "2026-06-01"
    assert ledger.revisions(case["product_model"], "silicon", at=inside) == tuple(expected["revisions_inside_window"])
    assert ledger.revisions(case["product_model"], "silicon", at=outside) == tuple(expected["revisions_outside_window"])
    assert ledger.consensus_revision(case["product_model"], "silicon", at=inside) == expected["consensus_inside_window"]
    assert ledger.consensus_revision(case["product_model"], "silicon", at=outside) is None


def test_unknown_revision_keeps_model_facts_and_infers_no_default() -> None:
    case = next(c for c in CASES if c["case_id"] == "hr-06-unknown-revision-model-facts")
    ledger = _ledger(case)
    expected = case["expected"]
    assert ledger.revisions(case["product_model"]) == tuple(expected["revisions_any"])
    assert ledger.consensus_revision(case["product_model"], "board") is None
    assert ledger.consensus_revision(case["product_model"], "silicon") is None
    document = ledger.to_document(case["product_model"])
    assert document["product_model"] == case["product_model"]
    assert document["revision_claims"] == []
    assert validate_document(document) == []


def test_forbidden_unit_serial_is_refused() -> None:
    case = next(c for c in CASES if c["case_id"] == "hr-07-forbidden-unit-serial")
    with pytest.raises(RevisionError, match="forbidden keys"):
        _ledger(case)


def test_document_round_trip_is_lossless_and_clean() -> None:
    for case in CASES:
        if case["case_id"] == "hr-07-forbidden-unit-serial":
            continue
        ledger = _ledger(case)
        document = ledger.to_document(case["product_model"])
        assert validate_document(document) == [], case["case_id"]
        rebuilt = load_document(copy.deepcopy(document))
        assert rebuilt.to_document(case["product_model"]) == document, case["case_id"]


def test_schema_json_is_self_consistent() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {"schema_version", "product_model", "revision_claims"}
    claim_schema = schema["properties"]["revision_claims"]["items"]
    assert claim_schema["additionalProperties"] is False
    assert set(claim_schema["required"]) == {"revision", "source", "source_claim_id", "scope", "evidence"}
    assert claim_schema["properties"]["scope"]["enum"] == ["board", "stepping", "silicon"]
    assert find_forbidden_keys(schema) == []


def test_malformed_documents_fail_closed() -> None:
    case = next(c for c in CASES if c["case_id"] == "hr-01-two-steppings")
    ledger = _ledger(case)
    document = ledger.to_document(case["product_model"])
    broken = copy.deepcopy(document)
    broken["schema_version"] = "9.9.9"
    assert any("schema_version" in message for message in validate_document(broken))
    broken = copy.deepcopy(document)
    broken["revision_claims"][0]["scope"] = "watts"
    assert any("scope" in message for message in validate_document(broken))
    with pytest.raises(RevisionError, match="product_model must be"):
        ledger.add_claim("", {"revision": "A0", "source": "s", "source_claim_id": "x", "scope": "board", "evidence": "e"})
    with pytest.raises(RevisionError, match="claim must be"):
        ledger.add_claim("model-x", "not-a-claim")
