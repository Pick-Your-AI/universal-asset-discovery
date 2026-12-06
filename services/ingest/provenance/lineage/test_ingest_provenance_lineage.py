"""Tests for services/ingest/provenance/lineage/ingest_lineage.py.

Covers UAD-E12-WP06-T01: immutable source identifier, raw reference + SHA-256
digest, schema/collector versions and distinct observed_at vs ingested_at
carried from envelope to canonical projection; missing observed_at never
invented; prior provenance never overwritten; two competing sources round
trip across replay with lineage still attributable after redaction.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from ingest_lineage import (  # noqa: E402
    DigestMismatch,
    Lineage,
    LineageError,
    MissingObservedAt,
    PROJECTION_LINEAGE_FIELDS,
    PROVENANCE_VERSION,
    ProvenanceConflict,
    attach_to_projection,
    build_lineage,
    merge_into_store,
    merge_lineage,
)
from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

NORMALIZER_DIR = ROOT / "services" / "ingest" / "normalize" / "canonical"
sys.path.insert(0, str(NORMALIZER_DIR))
from canonical_normalizer import normalize_record  # noqa: E402

DEVICE_ID = "15941709-aeca-49bd-bad5-7bda6f21a620"


def _envelope(source_id: str, source_record_id: str, raw_value: dict | None = None, **overrides) -> dict:
    record = {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "device_id": DEVICE_ID,
        "observation_id": "a0000000-0000-4000-8000-000000000001",
        "observed_at": "2026-01-02T03:00:00Z",
        "ingested_at": "2026-01-02T03:00:02Z",
        "collector_version": "boinc-passive-synthetic-1a",
        "schema_version": "1.0.0",
        "raw_value": {"p_ncpus": 8} if raw_value is None else raw_value,
        "normalized_value": {
            "field_name": "cpu_logical_processors",
            "value": 8,
            "value_state": "observed",
            "specificity": "structured_attribute",
            "permission_state": "granted",
            "lineage_group": "boinc-native",
            "derived_from_record_id": None,
            "passive_only": True,
        },
        "catalog_id": None,
        "match_confidence": None,
    }
    record.update(overrides)
    return record


def test_lineage_carries_identifier_reference_versions_and_distinct_timestamps() -> None:
    lineage = build_lineage(
        _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0001"),
        raw_reference="blob:raw-envelopes/lin-0001",
    )
    assert lineage.source_id == "b418a908-a91a-4e19-aea9-6313375a8a53"
    assert lineage.source_record_id == "lin-0001"
    assert lineage.device_id == DEVICE_ID
    assert lineage.observed_at == "2026-01-02T03:00:00Z"
    assert lineage.ingested_at == "2026-01-02T03:00:02Z"
    assert lineage.observed_at != lineage.ingested_at  # distinct, never conflated
    assert lineage.collector_version == "boinc-passive-synthetic-1a"
    assert lineage.schema_version == "1.0.0"
    assert lineage.raw_reference == "blob:raw-envelopes/lin-0001"
    assert lineage.raw_sha256.startswith("sha256:")
    assert lineage.to_dict()["provenance_version"] == PROVENANCE_VERSION


def test_missing_observed_at_is_never_invented() -> None:
    envelope = _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0002")
    del envelope["observed_at"]
    with pytest.raises(MissingObservedAt) as excinfo:
        build_lineage(envelope)
    assert excinfo.value.code == "missing_observed_at"
    assert "observed_at" not in envelope  # nothing was written back


def test_skew_and_invalid_timestamps_are_rejected() -> None:
    skew = _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0003", ingested_at="2026-01-02T02:59:59Z")
    with pytest.raises(LineageError) as excinfo:
        build_lineage(skew)
    assert excinfo.value.code == "timestamp_skew"

    invalid = _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0004", observed_at="not-a-time")
    with pytest.raises(LineageError) as excinfo:
        build_lineage(invalid)
    assert excinfo.value.code == "invalid_timestamp"


def test_recorded_digest_mismatch_is_never_overwritten() -> None:
    envelope = _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0005")
    envelope["payload_sha256"] = sha256(canonical({"other": True}))
    with pytest.raises(DigestMismatch) as excinfo:
        build_lineage(envelope)
    assert excinfo.value.recorded != excinfo.value.expected


def test_digest_matches_provenance_package_and_canonical_normalizer() -> None:
    envelope = _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0006")
    lineage = build_lineage(envelope)
    assert lineage.raw_sha256 == sha256(canonical(envelope["raw_value"]))
    normalized = normalize_record(envelope)
    assert lineage.raw_sha256 == normalized["observation"]["raw_lineage"]["raw_digest"]


def test_merge_new_identical_and_conflict_keep_prior_intact() -> None:
    first = build_lineage(_envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0007"))
    prior_copy = copy.deepcopy(first)

    kept, action = merge_lineage(None, first)
    assert action == "new" and kept == first

    kept, action = merge_lineage(first, copy.deepcopy(first))
    assert action == "identical"
    assert kept is first  # the prior record is returned, never replaced

    conflicting = build_lineage(
        _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0007", ingested_at="2026-01-02T03:00:09Z")
    )
    with pytest.raises(ProvenanceConflict) as excinfo:
        merge_lineage(first, conflicting)
    assert "ingested_at" in excinfo.value.fields
    assert excinfo.value.prior is first
    assert first == prior_copy  # prior untouched


def test_round_trip_two_competing_sources_across_replay() -> None:
    boinc = build_lineage(
        _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "compete-boinc", raw_value={"p_ncpus": 8})
    )
    fah = build_lineage(
        _envelope(
            "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
            "compete-fah",
            raw_value={"cpus": 16},
            collector_version="fah-bastet-passive-synthetic-1a",
        )
    )
    store: dict = {}
    store, action = merge_into_store(store, boinc)
    assert action == "new"
    store, action = merge_into_store(store, fah)
    assert action == "new"
    assert len(store) == 2  # competing sources are distinct facts, both kept

    # Replay: identical records are no-ops and nothing changes.
    store, action = merge_into_store(store, copy.deepcopy(boinc))
    assert action == "identical"
    store, action = merge_into_store(store, copy.deepcopy(fah))
    assert action == "identical"
    assert set(store) == {boinc.identity_key(), fah.identity_key()}

    # Each value stays attributable to its own source, digest and timestamps.
    boinc_proj = boinc.projection_lineage()
    fah_proj = fah.projection_lineage()
    assert boinc_proj["source_id"] != fah_proj["source_id"]
    assert boinc_proj["raw_sha256"] != fah_proj["raw_sha256"]
    assert boinc_proj["observed_at"] == "2026-01-02T03:00:00Z"
    assert fah_proj["ingested_at"] == "2026-01-02T03:00:02Z"


def test_projection_lineage_is_redacted_but_attributable() -> None:
    lineage = build_lineage(
        _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0008"),
        raw_reference="blob:raw-envelopes/lin-0008",
    )
    projection_lineage = lineage.projection_lineage()
    assert set(projection_lineage) == set(PROJECTION_LINEAGE_FIELDS)
    assert "device_id" not in projection_lineage
    assert "raw_reference" not in projection_lineage
    assert projection_lineage["raw_sha256"].startswith("sha256:")
    assert projection_lineage["observed_at"] and projection_lineage["ingested_at"]

    projection = {"record_kind": "hardware_product", "kind": "cpu"}
    attached = attach_to_projection(projection, lineage)
    assert attached["lineage"] == projection_lineage

    # An identical attachment is a no-op; a different one never overwrites.
    attached_again = attach_to_projection(attached, lineage)
    assert attached_again is attached
    conflicting = build_lineage(
        _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0008", observed_at="2026-01-01T00:00:00Z")
    )
    with pytest.raises(ProvenanceConflict):
        attach_to_projection(attached, conflicting)
    assert attached["lineage"] == projection_lineage  # prior lineage intact


def test_lineage_is_immutable_and_deterministic() -> None:
    envelope = _envelope("b418a908-a91a-4e19-aea9-6313375a8a53", "lin-0009")
    first = build_lineage(copy.deepcopy(envelope))
    second = build_lineage(copy.deepcopy(envelope))
    assert first == second
    assert json.dumps(first.to_dict(), sort_keys=True) == json.dumps(second.to_dict(), sort_keys=True)
    with pytest.raises(Exception):
        first.source_record_id = "tampered"  # frozen dataclass: assignment fails
