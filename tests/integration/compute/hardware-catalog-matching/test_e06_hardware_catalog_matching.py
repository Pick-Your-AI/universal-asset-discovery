"""Tests for the hardware catalog matching harness (#447).

Links normalized E06 observations to E08 catalog identity through the #600
candidate API: exact synthetic PCI tuple resolves with a supported revision;
ambiguous same-vendor/device stays unresolved; whitespace-only aliases
resolve via the alias path; no-match records stay unresolved; tied revisions
stay null. Candidate links are reproducible, source values unchanged, and
provenance is preserved verbatim. Passive Phase 1 only: synthetic replay,
no workload/credentials/live endpoints/execution. Standard library only
(Python 3.12+).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))

import e06_hardware_catalog_matching as hcm  # noqa: E402

from uad_hardware_catalog_matching import HardwareCatalogMatcher  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "hardware-catalog-matching.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _case(case_id: str) -> dict:
    return next(case for case in CASES if case["case_id"] == case_id)


def _harness(case: dict) -> hcm.CatalogMatchHarness:
    matcher = HardwareCatalogMatcher()
    for model in FIXTURE["models"]:
        result = matcher.apply({"target_collection": "hardware_catalog", "operation": "register_model", "model": model})
        assert result["disposition"] == "accepted", result
    if "alias" in case:
        registered = matcher.apply(
            {"target_collection": "hardware_catalog", "operation": "register_alias", "alias": case["alias"]}
        )
        assert registered["disposition"] == "accepted", registered
    revision_map = case.get("revision_map_override", FIXTURE["revision_map"])
    return hcm.CatalogMatchHarness(matcher, revision_map=dict(revision_map))


def test_exact_pci_tuple_resolves_with_unique_revision_and_is_reproducible() -> None:
    case = _case("hcm-01-exact-pci-tuple")
    harness = _harness(case)
    expected = case["expected"]
    before = copy.deepcopy(case["observation"])

    result = harness.match(case["tenant_id"], case["observation"])
    assert result.outcome == expected["outcome"]
    assert result.subject_id == expected["subject_id"]
    assert result.method == expected["method"]
    assert result.confidence == expected["confidence"]
    assert result.revision == expected["revision"]
    assert result.algorithm_revision == "1.0.0"
    assert case["observation"] == before  # source values unchanged

    replay = harness.match(case["tenant_id"], case["observation"])
    assert replay == result  # reproducible link


def test_ambiguous_same_vendor_device_stays_unresolved() -> None:
    case = _case("hcm-02-ambiguous-same-vendor-device")
    harness = _harness(case)
    expected = case["expected"]
    result = harness.match(case["tenant_id"], case["observation"])
    assert result.outcome == expected["outcome"]
    assert result.subject_id is None
    assert result.method == expected["method"]
    assert result.confidence is None
    assert result.candidates == tuple(expected["candidates"])
    assert result.revision is None


def test_whitespace_only_alias_resolves_via_alias_path() -> None:
    case = _case("hcm-03-whitespace-only-alias")
    harness = _harness(case)
    expected = case["expected"]
    result = harness.match(case["tenant_id"], case["observation"])
    assert result.outcome == expected["outcome"]
    assert result.subject_id == expected["subject_id"]
    assert result.method == expected["method"]
    assert result.confidence == expected["confidence"]
    assert result.revision == expected["revision"]


def test_no_match_record_stays_unresolved() -> None:
    case = _case("hcm-04-no-match-record")
    harness = _harness(case)
    expected = case["expected"]
    result = harness.match(case["tenant_id"], case["observation"])
    assert result.outcome == expected["outcome"]
    assert result.subject_id is None
    assert result.method == expected["method"]
    assert result.confidence is None
    assert result.candidates == ()
    assert result.revision is None


def test_tied_revision_stays_null() -> None:
    case = _case("hcm-05-tied-revision-stays-null")
    harness = _harness(case)
    expected = case["expected"]
    result = harness.match(case["tenant_id"], case["observation"])
    assert result.outcome == expected["outcome"]
    assert result.subject_id == expected["subject_id"]
    assert result.revision is None  # two supported revisions -> never guessed


def test_provenance_preserved_verbatim() -> None:
    case = _case("hcm-01-exact-pci-tuple")
    harness = _harness(case)
    result = harness.match(case["tenant_id"], case["observation"])
    observation = case["observation"]
    assert result.observed_at == observation["observed_at"]
    assert result.ingested_at == observation["ingested_at"]
    assert result.device_uuid == observation["device_uuid"]
    assert result.source_record_id == observation["source_record_id"]
    assert result.adapter_version == observation["adapter_version"]
    assert result.schema_version == observation["schema_version"]
    assert result.tenant_id == case["tenant_id"]


def test_passive_phase_1_boundaries_hold() -> None:
    dumped = json.dumps(FIXTURE)
    for phrase in ("no workload", "no credentials", "no live endpoints", "no execution claim"):
        assert phrase in dumped, phrase


def test_malformed_observations_fail_closed() -> None:
    case = _case("hcm-01-exact-pci-tuple")
    harness = _harness(case)
    with pytest.raises(hcm.CatalogMatchError, match="tenant_id must be"):
        harness.match("", case["observation"])
    broken = copy.deepcopy(case["observation"])
    del broken["normalized"]
    with pytest.raises(hcm.CatalogMatchError, match="normalized must be an object"):
        harness.match(case["tenant_id"], broken)
    with pytest.raises(hcm.CatalogMatchError, match="observation must be an object"):
        harness.match(case["tenant_id"], "not-an-observation")
    incomplete = copy.deepcopy(case["observation"])
    incomplete["observed_at"] = ""
    with pytest.raises(hcm.CatalogMatchError, match="observed_at must be"):
        harness.match(case["tenant_id"], incomplete)
