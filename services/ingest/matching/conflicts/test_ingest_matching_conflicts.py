"""Offline tests for ingest matching conflict resolution (#903)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PACKAGES_DIR = Path(__file__).resolve().parents[4] / "packages"
for directory in (HERE, str(PACKAGES_DIR)):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from matching_conflicts import (  # noqa: E402
    CONTRACT_VERSION_STR,
    MatchingConflictStore,
    resolve_matching_conflict,
)

FIXTURE_PATH = HERE / "matching-conflicts-fixtures.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR
    assert fixture["policy_version"] == "uad.conflict-policy@1.0.0"


def test_each_scenario() -> None:
    fixture = _load_fixture()
    for scenario in fixture["scenarios"]:
        result = resolve_matching_conflict(
            scenario["claims"],
            revoked_sources=frozenset(scenario["revoked_sources"]),
        )
        expected = scenario["expected"]
        assert result.preferred_claim_id == expected["preferred_claim_id"], scenario["case_id"]
        assert result.decided_by == expected["decided_by"], scenario["case_id"]
        assert result.tie is expected["tie"], scenario["case_id"]
        assert result.all_claim_ids == tuple(expected["all_claim_ids"]), scenario["case_id"]
        assert result.revoked_claim_ids == tuple(expected["revoked_claim_ids"]), scenario["case_id"]


def test_replay_is_reproducible() -> None:
    claims = [
        {"claim_id": "c1", "value": "A", "source_kind": "boinc", "confidence_tier": "evidence_backed",
         "precision": "exact", "observed_at": "2026-01-01T00:00:00+00:00"},
        {"claim_id": "c2", "value": "B", "source_kind": "fah", "confidence_tier": "public_spec",
         "precision": "exact", "observed_at": "2026-01-01T00:00:00+00:00"},
    ]
    first = resolve_matching_conflict(claims)
    second = resolve_matching_conflict(claims)
    assert first == second
    assert first.preferred_claim_id == "c2"


def test_original_evidence_is_never_overwritten() -> None:
    claims = [
        {"claim_id": "c1", "value": "A", "source_kind": "boinc", "confidence_tier": "evidence_backed",
         "precision": "exact", "observed_at": "2026-01-01T00:00:00+00:00"},
        {"claim_id": "c2", "value": "B", "source_kind": "fah", "confidence_tier": "public_spec",
         "precision": "exact", "observed_at": "2026-01-01T00:00:00+00:00"},
    ]
    before = [dict(c) for c in claims]
    result = resolve_matching_conflict(claims, revoked_sources=frozenset({"fah"}))
    assert claims == before  # input untouched
    assert result.all_claim_ids == ("c1", "c2")  # both claims retained
    assert result.revoked_claim_ids == ("c2",)  # revoked, not deleted


def test_reversible_adjudication() -> None:
    store = MatchingConflictStore()

    def claim(cid, value, source_kind):
        return {
            "claim_id": cid, "tenant_id": "t1", "device_id": "d1", "field": "hardware_catalog_id",
            "value": value, "source_kind": source_kind, "confidence_tier": "evidence_backed",
            "precision": "exact", "observed_at": "2026-01-01T00:00:00+00:00",
            "raw_digest": "sha256:" + "0" * 64,
        }

    store.add_claim(claim("c1", "product-A", "boinc"))
    store.add_claim(claim("c2", "product-B", "fah"))

    before = store.view("t1", "d1", "hardware_catalog_id")
    assert before["conflict"]["preferred_claim_id"] == "c1"

    store.adjudicate("t1", "d1", "hardware_catalog_id", "adj-1", "reviewer",
                     "human review chose B", "evidence-url", "2026-01-02T00:00:00+00:00",
                     chosen_claim_id="c2")
    adjudicated = store.view("t1", "d1", "hardware_catalog_id")
    assert adjudicated["conflict"]["preferred_claim_id"] == "c2"
    assert adjudicated["conflict"]["status"] == "adjudicated"

    store.revert("t1", "d1", "hardware_catalog_id", "adj-1", "rev-1", "reviewer",
                 "revert to policy", "2026-01-03T00:00:00+00:00")
    reverted = store.view("t1", "d1", "hardware_catalog_id")
    assert reverted["conflict"]["preferred_claim_id"] == "c1"
    assert reverted["conflict"]["status"] == "resolved_by_policy"
