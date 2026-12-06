"""Tests for collectors/foldingathome/observation-normalization/fah_normalize.py.

Covers UAD-E05-WP14-T01: CPU/GPU/hardware/capacity/health claims projected
into the E02 envelope v2 with units preserved, explicit unverified status,
nullable observed_at, zero PII/account/workload mutation, cross-family
refusal, and equivalent two-version synthetic payloads.
Table-driven over tests/fixtures/planning/e05/normalize.json.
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

from fah_normalize import normalize_observation  # noqa: E402

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "normalize.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
BASE_CONTEXT = FIXTURE["context"]
CASES = FIXTURE["cases"]


def _context(case: dict) -> dict:
    context = copy.deepcopy(BASE_CONTEXT)
    context.update(case.get("context_overrides", {}))
    return context


@pytest.mark.parametrize(
    "case", [c for c in CASES if "snapshot" in c],
    ids=[c["case_id"] for c in CASES if "snapshot" in c],
)
def test_normalization_fixture_cases(case: dict) -> None:
    snapshot = copy.deepcopy(case["snapshot"])
    envelope = normalize_observation(snapshot, _context(case))
    expected = case["expected"]
    normalized = envelope["normalized_value"]

    assert envelope["schema_version"] == "2.0.0"
    assert envelope["payload_schema"]["id"] == "uad.payload.foldingathome.bastet"
    assert envelope["payload_schema"]["version"] == "1.0.0"
    assert envelope["source_id"] == BASE_CONTEXT["source_id"]
    assert envelope["idempotency_key"].startswith("uad-idem-v1/")
    assert envelope["consent"]["purpose"] == "passive_discovery"
    assert envelope["catalog_id"] is None and envelope["match_confidence"] is None
    assert envelope["quality"]["state"] == expected.get("quality", envelope["quality"]["state"])

    if "client_family" in expected:
        assert normalized["meta"]["client_family"] == expected["client_family"]
    if "client_version" in expected:
        assert normalized["meta"]["client_version"] == expected["client_version"]
    if "unsupported" in expected:
        assert normalized["meta"]["unsupported"] == expected["unsupported"]
    if "logical_processors" in expected:
        assert normalized["cpu"]["logical_processors"]["value"] == expected["logical_processors"]
    if "logical_processors_null" in expected:
        assert normalized["cpu"]["logical_processors"]["value"] is None
        assert normalized["cpu"]["logical_processors"]["unit"] == "count"
        assert normalized["cpu"]["logical_processors"]["unverified"] is True
    if "slot_threads" in expected:
        threads = normalized["cpu"]["slot_threads"]
        assert [(t["slot_id"], t["threads"]) for t in threads] == [
            (t["slot_id"], t["threads"]) for t in expected["slot_threads"]
        ]
        assert all(t["unverified"] is True for t in threads)
    if "slot_threads_empty" in expected:
        assert normalized["cpu"]["slot_threads"] == []
    if "vram" in expected:
        assert normalized["gpu"]["devices"][0]["vram"]["value"] == expected["vram"]
        assert normalized["gpu"]["devices"][0]["vram"]["unit"] == "MB"
        assert normalized["gpu"]["devices"][0]["vram"]["unverified"] is True
    if "memory_limit_null" in expected:
        memory = next(
            hint for hint in normalized["capacity"]["hints"] if hint["kind"] == "memory_limit"
        )
        assert memory["value"] is None and memory["unverified"] is True
    if "vram_absent" in expected:
        assert normalized["gpu"]["devices"] == []
    if "health_accepted" in expected:
        assert normalized["health"]["disposition"] == "accepted"
        assert normalized["health"]["record"]["status"] in (
            "healthy", "paused", "error", "offline", "unknown",
        )
    if "health_disposition" in expected:
        assert normalized["health"]["disposition"] == expected["health_disposition"]
    if "health_reason" in expected:
        assert normalized["health"]["reason"] == expected["health_reason"]
    if "observed_at_null" in expected:
        assert envelope["observed_at"] is None
    if "redacted_keys" in expected:
        assert sorted(envelope["raw_value"]["redacted_keys"]) == sorted(expected["redacted_keys"])
    if "pii_absent_from_raw" in expected:
        raw_dump = json.dumps(envelope["raw_value"], sort_keys=True)
        for token in ("SYNTH-DONOR", "SYNTH-ACCOUNT", "SYNTH-PASSKEY"):
            assert token not in raw_dump
    assert snapshot == case["snapshot"]  # never mutated


def test_nullable_observed_at_never_invented() -> None:
    case = next(c for c in CASES if c["case_id"] == "norm-02-nullable-observed")
    envelope = normalize_observation(copy.deepcopy(case["snapshot"]), _context(case))
    assert envelope["observed_at"] is None
    assert envelope["normalized_value"]["health"]["reason"] == "missing_timestamp"


def test_cross_family_input_is_refused() -> None:
    case = next(c for c in CASES if c["case_id"] == "norm-06-cross-family-refused")
    with pytest.raises(ValueError, match="cross-family"):
        normalize_observation(case["input"], copy.deepcopy(BASE_CONTEXT))


def test_equivalent_two_version_payloads_normalize_identically() -> None:
    case = next(c for c in CASES if c["case_id"] == "norm-08-equivalent-versions")
    first = normalize_observation(copy.deepcopy(case["snapshots"][0]), copy.deepcopy(BASE_CONTEXT))
    second = normalize_observation(copy.deepcopy(case["snapshots"][1]), copy.deepcopy(BASE_CONTEXT))
    assert first["normalized_value"]["meta"]["client_version"] == "8.5.7"
    assert second["normalized_value"]["meta"]["client_version"] == "8.5.9"
    first_claims = {key: value for key, value in first["normalized_value"].items() if key != "meta"}
    second_claims = {key: value for key, value in second["normalized_value"].items() if key != "meta"}
    assert first_claims == second_claims


def test_every_claim_is_unverified() -> None:
    case = next(c for c in CASES if c["case_id"] == "norm-01-full")
    envelope = normalize_observation(copy.deepcopy(case["snapshot"]), copy.deepcopy(BASE_CONTEXT))
    for claim in (envelope["normalized_value"]["cpu"]["logical_processors"],):
        assert claim["unverified"] is True
    for hint in envelope["normalized_value"]["capacity"]["hints"]:
        assert hint["unverified"] is True
    for item in envelope["normalized_value"]["hardware"]:
        assert item["unverified"] is True


def test_context_validation_fails_closed() -> None:
    case = CASES[0]
    context = copy.deepcopy(BASE_CONTEXT)
    del context["observed_at"]
    with pytest.raises(ValueError, match="missing context keys"):
        normalize_observation(copy.deepcopy(case["snapshot"]), context)
