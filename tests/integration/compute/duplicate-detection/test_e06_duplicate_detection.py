"""Tests for the duplicate detection harness (#445).

Idempotent ingestion keyed on (tenant, device UUID, source ID, stable
source record, source event identity): exact retries emit one observation;
payload variants, later readings and second-source corroborations retain
their own lineage; out-of-order delivery dedups by identity, not arrival
order; provenance fields are preserved verbatim. Passive Phase 1 only:
synthetic replay, no workload/credentials/live endpoints/execution.
Standard library only (Python 3.12+).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))

import e06_duplicate_detection as dd  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "duplicate-detection.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _case(case_id: str) -> dict:
    return next(case for case in CASES if case["case_id"] == case_id)


def _replay(case: dict) -> tuple[dd.DuplicateDetector, list[str]]:
    detector = dd.DuplicateDetector()
    outcomes = [detector.ingest(observation) for observation in case["observations"]]
    return detector, outcomes


def test_fixture_metadata_is_synthetic_and_pinned() -> None:
    dd.check_fixture_metadata(FIXTURE)


def test_duplicate_delivery_emits_one_observation() -> None:
    case = _case("dd-01-duplicate-delivery")
    detector, outcomes = _replay(case)
    expected = case["expected"]
    assert outcomes == expected["outcomes"]
    tenant, uuid, _source, _record, event_id = case["observations"][0]["tenant_id"], case["observations"][0]["device_uuid"], None, None, case["observations"][0]["event_id"]
    assert detector.unique_event_count(tenant, uuid, event_id) == expected["unique_event_count"]
    assert len(detector.records()) == 1


def test_out_of_order_delivery_dedups_by_identity() -> None:
    case = _case("dd-02-out-of-order-delivery")
    detector, outcomes = _replay(case)
    expected = case["expected"]
    assert outcomes == expected["outcomes"]
    tenant = case["observations"][0]["tenant_id"]
    uuid = case["observations"][0]["device_uuid"]
    assert len(detector.records()) == expected["unique_event_count"]
    assert detector.unique_event_count(tenant, uuid, "ev-1") == 1
    assert detector.unique_event_count(tenant, uuid, "ev-2") == 1


def test_payload_variant_on_same_key_retains_its_own_lineage() -> None:
    case = _case("dd-03-payload-variant-same-key")
    detector, outcomes = _replay(case)
    expected = case["expected"]
    assert outcomes == expected["outcomes"]
    key = dd.event_key(detector.records()[0])
    lineage = detector.lineage(key)
    assert len(lineage) == expected["lineage_entries"]
    assert [record.payload["gpu_count"] for record in lineage] == expected["values_retained"]


def test_second_collector_corroboration_retains_both_sources() -> None:
    case = _case("dd-04-second-collector-corroboration")
    detector, outcomes = _replay(case)
    expected = case["expected"]
    assert outcomes == expected["outcomes"]
    tenant = case["observations"][0]["tenant_id"]
    uuid = case["observations"][0]["device_uuid"]
    assert detector.sources_for_event(tenant, uuid, "ev-4") == tuple(expected["sources"])
    assert detector.unique_event_count(tenant, uuid, "ev-4") == expected["unique_event_count"]
    # Both records kept: corroboration adds lineage, never deletes.
    assert len(detector.records()) == 2


def test_later_reading_keeps_previous_lineage() -> None:
    case = _case("dd-05-later-reading")
    detector, outcomes = _replay(case)
    expected = case["expected"]
    assert outcomes == expected["outcomes"]
    key = dd.event_key(detector.records()[0])
    assert len(detector.lineage(key)) == expected["lineage_entries"]
    observed = [record.observed_at for record in detector.lineage(key)]
    assert observed == ["2026-02-11T09:40:00Z", "2026-02-11T10:00:00Z"]


def test_provenance_preserved_verbatim() -> None:
    case = _case("dd-06-provenance-preserved")
    detector, outcomes = _replay(case)
    assert outcomes == ["new"]
    record = detector.records()[0]
    expected = case["expected"]
    assert record.observed_at == expected["observed_at"]
    assert record.ingested_at == expected["ingested_at"]
    assert record.source_record_id == expected["source_record_id"]
    assert record.adapter_version == expected["adapter_version"]
    assert record.schema_version == expected["schema_version"]
    assert record.device_uuid == expected["device_uuid"]
    assert record.tenant_id == "tenant-a"


def test_passive_phase_1_boundaries_hold() -> None:
    dumped = json.dumps(FIXTURE)
    for phrase in ("no workload", "no credentials", "no live endpoints", "no execution claim"):
        assert phrase in dumped, phrase


def test_malformed_observations_fail_closed() -> None:
    detector = dd.DuplicateDetector()
    with pytest.raises(dd.DuplicateDetectionError, match="payload must be an object"):
        detector.ingest({"tenant_id": "t", "device_uuid": "u", "source_id": "s", "source_record_id": "r", "event_id": "e", "observed_at": "a", "ingested_at": "b", "adapter_version": "1.0.0", "schema_version": "1.0.0", "payload": "not-an-object"})
    with pytest.raises(dd.DuplicateDetectionError, match="tenant_id must be"):
        detector.ingest({"tenant_id": "", "device_uuid": "u", "source_id": "s", "source_record_id": "r", "event_id": "e", "observed_at": "a", "ingested_at": "b", "adapter_version": "1.0.0", "schema_version": "1.0.0", "payload": {}})
    with pytest.raises(dd.DuplicateDetectionError, match="must be an Observation"):
        detector.ingest("not-an-observation")
    assert detector.records() == ()
