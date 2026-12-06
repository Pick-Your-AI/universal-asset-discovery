"""Tests for collectors/foldingathome/source-attribution/fah_attribution.py.

Covers UAD-E05-WP15-T01: audit trail from the normalized GPU claim through
the sanitized record to the immutable synthetic input; replay resolves
identical provenance; separate source devices match a shared candidate
without cross-tenant linkage; digest mismatches fail closed; PII in the
sanitized record is refused. Table-driven over
tests/fixtures/planning/e05/fah-lineage.json.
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

from fah_attribution import (  # noqa: E402
    AttributionError,
    build_attribution,
    match_candidate,
    replay,
    verify_audit,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-lineage.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE["cases"]


def _record(case: dict) -> object:
    envelope = copy.deepcopy(case["envelope"])
    return build_attribution(envelope, case["raw"].encode("utf-8"))


def test_audit_trail_from_normalized_gpu_claim_through_sanitized_record() -> None:
    case = next(c for c in CASES if c["case_id"] == "lin-01-gpu-claim-audit")
    before = copy.deepcopy(case["envelope"])
    record = _record(case)
    expected = case["expected"]

    assert record.source_family == expected["source_family"]
    assert record.source_version == expected["source_version"]
    assert [event.event for event in record.audit_trail] == expected["audit_steps"]
    assert [event.sequence for event in record.audit_trail] == [1, 2, 3, 4]
    assert record.observed_at == "2026-02-01T10:00:00Z"
    assert record.ingested_at == "2026-02-01T10:00:02Z"

    device = record.sanitized_record["devices"][0]
    assert device["vendor"]["value"] == expected["sanitized_vendor"]
    assert device["vram"]["value"] == expected["sanitized_vram"]
    assert device["vram"]["unit"] == expected["sanitized_vram_unit"]
    assert device["verification_state"] == "unverified"

    dumped = json.dumps(record.sanitized_record, sort_keys=True)
    for token in (case["envelope"]["tenant_id"], case["envelope"]["device_id"]):
        assert token not in dumped
    assert verify_audit(record) == []

    # The synthetic input is immutable and the digest is its sha256.
    assert isinstance(record.raw_reference["bytes"], bytes)
    assert record.raw_digest.startswith("sha256:")
    assert case["envelope"] == before


def test_replay_resolves_identical_provenance() -> None:
    case = next(c for c in CASES if c["case_id"] == "lin-02-replay-identical")
    record = _record(case)
    identical, rebuilt = replay(record)
    assert identical is True
    assert rebuilt.attribution_id == record.attribution_id
    assert rebuilt.candidate_id == record.candidate_id
    assert rebuilt.raw_digest == record.raw_digest
    assert rebuilt.sanitized_record == record.sanitized_record


def test_separate_source_devices_match_without_cross_tenant_linkage() -> None:
    case = next(c for c in CASES if c["case_id"] == "lin-03-cross-tenant-devices-match")
    first_env = copy.deepcopy(case["records"][0])
    second_env = copy.deepcopy(case["records"][1])
    gpu_claims = {
        "meta": {"client_family": "bastet-v8.5", "client_version": "8.5.7"},
        "gpu": {
            "devices": [
                {
                    "index": 0,
                    "vendor": {"value": "nvidia", "unit": None, "source_field": "info.gpus[0].vendor"},
                    "description": {"value": "Synthetic RTX", "unit": None, "source_field": "info.gpus[0].description"},
                    "vram": {"value": 8192, "unit": "MB", "source_field": "info.gpus[0].memory"},
                }
            ]
        },
    }
    for record in (first_env, second_env):
        record.update(
            {
                "observed_at": "2026-02-01T10:00:00Z",
                "ingested_at": "2026-02-01T10:00:02Z",
                "raw_value": {},
                "normalized_value": copy.deepcopy(gpu_claims),
            }
        )
    first = build_attribution(first_env, first_env["raw"].encode("utf-8"))
    second = build_attribution(second_env, second_env["raw"].encode("utf-8"))

    result = match_candidate(first, second)
    assert result["same_candidate"] is True
    assert first.tenant_id not in result["candidate_id"]
    assert first.device_id not in result["candidate_id"]
    assert second.tenant_id not in result["candidate_id"]
    assert second.device_id not in result["candidate_id"]
    assert first.attribution_id != second.attribution_id


def test_digest_mismatch_fails_closed() -> None:
    case = next(c for c in CASES if c["case_id"] == "lin-04-digest-mismatch")
    with pytest.raises(AttributionError, match="digest mismatch"):
        _record(case)


def test_pii_in_sanitized_record_is_refused() -> None:
    case = next(c for c in CASES if c["case_id"] == "lin-05-pii-refused")
    with pytest.raises(AttributionError, match="linkage keys"):
        _record(case)


def test_malformed_envelopes_fail_closed() -> None:
    with pytest.raises(AttributionError, match="missing tenant_id"):
        build_attribution({"device_id": "x"}, b"raw")
    case = next(c for c in CASES if c["case_id"] == "lin-01-gpu-claim-audit")
    envelope = copy.deepcopy(case["envelope"])
    with pytest.raises(AttributionError, match="raw reference must be bytes"):
        build_attribution(envelope, "not-bytes")
