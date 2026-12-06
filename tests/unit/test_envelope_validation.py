"""Unit tests for services/ingest/validate/envelope/envelope_validator.py.

Covers the UAD-E12-WP04-T01 contract: malformed / unknown-extension /
unsupported-version distinctions, timestamp retention without invention,
clock-skew reporting, explicit unknown rules, passive-only rejection of
workload/control keys, strict unknown-field handling without silent coercion,
and payload size/depth limits. Table-driven over the canonical fixture cases.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "ingest" / "validate" / "envelope"))

from envelope_validator import (  # noqa: E402
    MAX_PAYLOAD_BYTES,
    validate_observation,
)

FIXTURE_PATH = (
    ROOT / "services" / "ingest" / "validate" / "envelope" / "fixtures" / "canonical-cases.json"
)
FIXTURE_DATA = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES = FIXTURE_DATA["cases"]

_VALID_BOINC = next(c["observation"] for c in CASES if c["case_id"] == "ENV-VALID-BOINC")


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_canonical_fixture_cases(case: dict) -> None:
    before = copy.deepcopy(case["observation"])
    result = validate_observation(case["observation"], source=case["source"])
    expected = case["expected"]

    assert result["valid"] is expected["valid"]
    codes = [error["code"] for error in result["errors"]]
    assert codes == expected["codes"], f"codes {codes} != expected {expected['codes']}"
    # Validation never mutates, drops or invents anything.
    assert case["observation"] == before


def test_missing_timestamp_is_never_invented() -> None:
    observation = copy.deepcopy(_VALID_BOINC)
    del observation["observed_at"]
    result = validate_observation(observation, source="boinc")
    assert result["valid"] is False
    assert [error["code"] for error in result["errors"]] == ["missing_field"]
    assert "observed_at" not in observation


def test_valid_timestamps_are_retained_verbatim() -> None:
    observation = copy.deepcopy(_VALID_BOINC)
    observed, ingested = observation["observed_at"], observation["ingested_at"]
    result = validate_observation(observation, source="boinc")
    assert result["valid"] is True
    assert observation["observed_at"] == observed
    assert observation["ingested_at"] == ingested


def test_unknown_fields_are_flagged_and_never_dropped() -> None:
    observation = copy.deepcopy(_VALID_BOINC)
    observation["raw_value"]["coprocessor_count"] = 2
    result = validate_observation(observation, source="boinc")
    assert result["valid"] is False
    assert any(
        error["code"] == "unknown_extension"
        and error["path"] == "raw_value.coprocessor_count"
        for error in result["errors"]
    )
    assert observation["raw_value"]["coprocessor_count"] == 2


def test_malformed_unknown_extension_and_unsupported_version_are_distinct() -> None:
    malformed = copy.deepcopy(_VALID_BOINC)
    malformed["match_confidence"] = 1.7
    malformed_result = validate_observation(malformed, source="boinc")
    assert [e["code"] for e in malformed_result["errors"]] == ["invalid_value"]

    extension = copy.deepcopy(_VALID_BOINC)
    extension["vendor_note"] = "hello"
    extension_result = validate_observation(extension, source="boinc")
    assert [e["code"] for e in extension_result["errors"]] == ["unknown_extension"]

    version = copy.deepcopy(_VALID_BOINC)
    version["schema_version"] = "9.9.9"
    version_result = validate_observation(version, source="boinc")
    assert [e["code"] for e in version_result["errors"]] == ["unsupported_schema_version"]


def test_unknown_value_stays_explicit_null_never_false() -> None:
    observation = copy.deepcopy(_VALID_BOINC)
    observation["normalized_value"].update(
        {"value": None, "value_state": "unavailable", "permission_state": "restricted"}
    )
    result = validate_observation(observation, source="boinc")
    assert result["valid"] is True
    assert observation["normalized_value"]["value"] is None
    assert observation["normalized_value"]["value"] is not False

    with_value = copy.deepcopy(observation)
    with_value["normalized_value"]["value"] = False
    result = validate_observation(with_value, source="boinc")
    assert result["valid"] is False
    assert [e["code"] for e in result["errors"]] == ["explicit_unknown_requires_null"]


def test_passive_only_rejects_workload_and_control_keys() -> None:
    for key in ("workload_started", "benchmark", "control"):
        observation = copy.deepcopy(_VALID_BOINC)
        observation["raw_value"][key] = True
        result = validate_observation(observation, source="boinc")
        assert result["valid"] is False, key
        assert [e["code"] for e in result["errors"]] == ["passive_phase1_violation"]

    non_passive = copy.deepcopy(_VALID_BOINC)
    non_passive["normalized_value"]["passive_only"] = False
    result = validate_observation(non_passive, source="boinc")
    assert [e["code"] for e in result["errors"]] == ["passive_phase1_violation"]


def test_oversized_payload_is_rejected() -> None:
    observation = copy.deepcopy(_VALID_BOINC)
    observation["raw_value"]["p_model"] = "x" * (MAX_PAYLOAD_BYTES + 1)
    result = validate_observation(observation, source="boinc")
    assert result["valid"] is False
    assert any(e["code"] == "payload_too_large" for e in result["errors"])


def test_clock_skew_is_reported_explicitly() -> None:
    observation = copy.deepcopy(_VALID_BOINC)
    observation["ingested_at"] = "2026-01-02T02:59:59Z"
    result = validate_observation(observation, source="boinc")
    assert result["valid"] is False
    assert [e["code"] for e in result["errors"]] == ["timestamp_skew"]
