"""Tests for services/ingest/normalize/canonical/canonical_normalizer.py.

Covers UAD-E12-WP05-T01: deterministic normalization keeps original units,
precision and unrecognized labels recoverable; raw remains immutable; typed
hardware/software observations carry explicit verification states; catalog
projections leak zero unit/tenant/serial identity. Includes a golden
mixed-source output covering locale, firmware string and unknown unit.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from canonical_normalizer import (  # noqa: E402
    canonical_json,
    normalize_record,
    projection_leaks_unit_identity,
)

DEVICE_ID = "15941709-aeca-49bd-bad5-7bda6f21a620"


def _envelope(
    field_name: str,
    value,
    *,
    value_state: str = "observed",
    specificity: str = "structured_attribute",
    permission_state: str = "granted",
    raw_value: dict | None = None,
) -> dict:
    return {
        "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
        "source_record_id": "norm-0001",
        "device_id": DEVICE_ID,
        "observation_id": "a0000000-0000-4000-8000-000000000001",
        "observed_at": "2026-01-02T03:00:00Z",
        "ingested_at": "2026-01-02T03:00:02Z",
        "collector_version": "boinc-passive-synthetic-1a",
        "schema_version": "1.0.0",
        "raw_value": {"p_ncpus": 8} if raw_value is None else raw_value,
        "normalized_value": {
            "field_name": field_name,
            "value": value,
            "value_state": value_state,
            "specificity": specificity,
            "permission_state": permission_state,
            "lineage_group": "boinc-native",
            "derived_from_record_id": None,
            "passive_only": True,
        },
        "catalog_id": None,
        "match_confidence": None,
    }


def test_cpu_record_normalizes_to_typed_hardware_observation() -> None:
    result = normalize_record(_envelope("cpu_logical_processors", 8))
    assert result["ok"] is True, result["errors"]
    observation = result["observation"]
    assert observation["observation_type"] == "hardware"
    assert observation["kind"] == "cpu"
    assert observation["field_name"] == "cpu_logical_processors"
    assert observation["verification_state"] == "verified"
    assert observation["unrecognized_label"] is None
    typed = observation["typed_value"]
    assert typed["value"] == 8 and isinstance(typed["value"], int)
    assert typed["value_type"] == "number"
    assert typed["unit"] == "count"
    assert typed["unit_original"] == "processors"
    assert typed["precision_preserved"] is True
    assert observation["raw_lineage"]["raw_digest"].startswith("sha256:")
    assert observation["raw_lineage"]["device_id"] == DEVICE_ID


def test_locale_formatted_number_is_preserved_and_not_reinterpreted() -> None:
    result = normalize_record(_envelope("cpu_clock_mhz", "3,14"))
    typed = result["observation"]["typed_value"]
    assert typed["value"] == "3,14"
    assert typed["value_type"] == "string"
    assert typed["numeric_interpretation"] is None
    assert typed["unverified_reason"] == "locale_separator_unparsed"
    assert result["observation"]["raw_value"] == {"p_ncpus": 8}


def test_firmware_string_is_preserved_exactly() -> None:
    result = normalize_record(_envelope("firmware_version", "v1.2.3-beta"))
    observation = result["observation"]
    assert observation["observation_type"] == "software"
    assert observation["kind"] == "firmware"
    typed = observation["typed_value"]
    assert typed["value"] == "v1.2.3-beta"
    assert typed["value_type"] == "string"
    assert typed["unit"] is None


def test_unknown_unit_and_unrecognized_field_are_recoverable() -> None:
    result = normalize_record(_envelope("gpu_flops", 900))
    observation = result["observation"]
    assert observation["kind"] == "generic"
    assert observation["unrecognized_label"] == "gpu_flops"
    typed = observation["typed_value"]
    assert typed["value"] == 900
    assert typed["unit"] == "unknown"
    assert typed["unit_original"] == "flops"


def test_unknown_value_state_stays_explicit() -> None:
    result = normalize_record(
        _envelope("cuda_capable", None, value_state="unavailable", permission_state="restricted")
    )
    assert result["observation"]["verification_state"] == "unknown"
    typed = result["observation"]["typed_value"]
    assert typed["value"] is None
    assert typed["value"] is not False
    assert typed["value_type"] == "null"


def test_raw_remains_immutable() -> None:
    envelope = _envelope("cpu_logical_processors", 8)
    before = copy.deepcopy(envelope)
    result = normalize_record(envelope)
    assert envelope == before

    # The result's raw copy is isolated from the input.
    result["observation"]["raw_value"]["p_ncpus"] = 999
    result["observation"]["normalized_value"]["value"] = 999
    assert envelope == before


def test_catalog_projection_leaks_zero_unit_tenant_serial_identity() -> None:
    result = normalize_record(_envelope("cpu_logical_processors", 8))
    projection = result["catalog_projection"]
    dumped = json.dumps(projection, sort_keys=True)
    assert "device_id" not in dumped
    assert "tenant" not in dumped
    assert "serial" not in dumped
    assert DEVICE_ID not in dumped
    assert projection_leaks_unit_identity(projection) == []
    assert set(projection["lineage"]) == {"source_id", "source_record_id", "raw_digest"}
    assert projection["record_kind"] == "hardware_product"


def test_golden_mixed_source_output() -> None:
    golden = [
        {
            "input": _envelope("cpu_clock_mhz", "3,14"),
            "expected": {
                "observation_type": "hardware",
                "kind": "cpu",
                "field_name": "cpu_clock_mhz",
                "typed_value": {
                    "value": "3,14",
                    "value_type": "string",
                    "unit": None,
                    "unit_original": None,
                    "numeric_interpretation": None,
                    "unverified_reason": "locale_separator_unparsed",
                },
                "verification_state": "verified",
                "unrecognized_label": None,
            },
        },
        {
            "input": _envelope("firmware_version", "v1.2.3-beta"),
            "expected": {
                "observation_type": "software",
                "kind": "firmware",
                "field_name": "firmware_version",
                "typed_value": {
                    "value": "v1.2.3-beta",
                    "value_type": "string",
                    "unit": None,
                    "unit_original": None,
                    "numeric_interpretation": None,
                },
                "verification_state": "verified",
                "unrecognized_label": None,
            },
        },
        {
            "input": _envelope("gpu_flops", 900),
            "expected": {
                "observation_type": "hardware",
                "kind": "generic",
                "field_name": "gpu_flops",
                "typed_value": {
                    "value": 900,
                    "value_type": "number",
                    "unit": "unknown",
                    "unit_original": "flops",
                    "precision_preserved": True,
                },
                "verification_state": "verified",
                "unrecognized_label": "gpu_flops",
            },
        },
    ]
    for case in golden:
        result = normalize_record(case["input"])
        assert result["ok"] is True
        observation = result["observation"]
        for key, expected_value in case["expected"].items():
            assert observation[key] == expected_value, (key, observation[key], expected_value)


def test_normalization_is_deterministic() -> None:
    envelope = _envelope("gpu_vram_mb", 8192.5)
    first = normalize_record(copy.deepcopy(envelope))
    second = normalize_record(copy.deepcopy(envelope))
    assert canonical_json(first) == canonical_json(second)
    # Float precision is preserved exactly.
    assert first["observation"]["typed_value"]["value"] == 8192.5


def test_invalid_input_is_reported_without_mutation() -> None:
    missing_normalized = _envelope("cpu_logical_processors", 8)
    del missing_normalized["normalized_value"]
    result = normalize_record(missing_normalized)
    assert result["ok"] is False
    assert any(e["code"] == "invalid_type" for e in result["errors"])
    assert result["observation"] is None

    missing_field_name = _envelope("cpu_logical_processors", 8)
    missing_field_name["normalized_value"] = {"value": 8}
    result = normalize_record(missing_field_name)
    assert result["ok"] is False
    assert any(e["code"] == "missing_field" for e in result["errors"])

    not_a_dict = normalize_record(["not", "an", "object"])
    assert not_a_dict["ok"] is False
