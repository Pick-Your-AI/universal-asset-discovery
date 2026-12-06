"""Tests for the UAD SMBIOS Identification schema, normalizer, validator, and fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from smbios_validator import SmbiosIdentifierStore  # noqa: E402

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.v1.json"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/hardware-catalog/smbios-identification.json"


def test_smbios_identification_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    props = schema["properties"]["smbios_identity"]["properties"]
    assert props["identity_status"]["enum"] == ["matched", "partial", "unmatched"]
    assert props["evidence"]["items"]["properties"]["rights"]["enum"] == [
        "cleared",
        "synthetic",
    ]


def test_smbios_identification_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    store = SmbiosIdentifierStore()
    results_by_case: dict[str, dict] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        res = store.apply(case["input"])
        results_by_case[case_id] = res

        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
            if "field" in expected:
                assert res.get("field") == expected["field"], case_id
            continue

        rec = res["record"]
        assert rec["collection"] == "hardware_catalog", case_id

        if "uuid_classification" in expected:
            assert rec["uuid_classification"] == expected["uuid_classification"], case_id
            continue
        if "smbios_read_error" in expected:
            assert rec["smbios_read_error"] == expected["smbios_read_error"], case_id
            continue

        identity = rec.get("smbios_identity", rec)
        if "identity_status" in expected:
            assert identity["identity_status"] == expected["identity_status"], case_id
        if "canonical_identifier" in expected:
            assert identity["canonical_identifier"] == expected["canonical_identifier"], case_id
        if "canonical_identifier_null" in expected:
            assert identity["canonical_identifier"] is None, case_id
        if "device_model_id_null" in expected:
            assert identity["device_model_id"] is None, case_id
        if "device_model_id_set" in expected:
            assert identity["device_model_id"] is not None, case_id
        if "fields" in expected:
            for field, value in expected["fields"].items():
                assert identity["fields"][field] == value, case_id
        if "unknown_fields" in expected:
            assert identity["unknown_fields"] == expected["unknown_fields"], case_id
        if "raw_evidence" in expected:
            assert identity["raw_evidence"] == expected["raw_evidence"], case_id
        if "claim_origins" in expected:
            assert [c["claim_origin"] for c in identity["claims"]] == expected["claim_origins"], case_id

        if "distinct_model_from_case" in expected:
            other = results_by_case[expected["distinct_model_from_case"]]["record"]["smbios_identity"]
            this = identity
            assert this["device_model_id"] != other["device_model_id"], case_id
        if "same_model_as_case" in expected:
            other = results_by_case[expected["same_model_as_case"]]["record"]["smbios_identity"]
            this = identity
            assert this["device_model_id"] == other["device_model_id"], case_id


def test_negative_controls_reject_serial_uuid_and_sku_keys() -> None:
    store = SmbiosIdentifierStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_smbios_type",
        "smbios_type": "2",
        "baseboard_manufacturer": "Synthetic Board Co.",
        "baseboard_product": "SynthBoard X1",
        "evidence": [
            {
                "kind": "smbios_table_snapshot",
                "source": "synthetic:smbios",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "claims": [],
    }
    for forbidden_key, dummy_value in (
        ("system_serial_number", "SYNTH-SYS-SN"),
        ("serial_number", "SYNTH-SN"),
        ("system_uuid", "550e8400-e29b-41d4-a716-446655440000"),
        ("uuid", "00000000-0000-0000-0000-000000000000"),
        ("sku", "SYNTH-SKU"),
        ("sku_number", "SYNTH-SKU-2"),
        ("chassis_asset_tag", "SYNTH-TAG"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_manufacturing", "SYNTH-SERIAL-SUBSTRING-KEY"),
    ):
        res = store.apply({**base, forbidden_key: dummy_value})
        assert res["disposition"] == "refused", forbidden_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in res["forbidden_fields"], forbidden_key

    nested = store.apply(
        {**base, "claims": [{
            "claim_id": "clm-nested-1",
            "field": "note",
            "value": {"system_uuid": "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"},
            "claim_origin": "observed",
            "source_id": "synth-source",
            "recorded_at": "2026-02-01T00:00:00Z",
        }]}
    )
    assert nested["disposition"] == "refused"
    assert nested["reason"] == "forbidden_unit_or_tenant_identifier"

    wrong_col = store.apply({**base, "target_collection": "user_data"})
    assert wrong_col["disposition"] == "refused"
    assert wrong_col["reason"] == "forbidden_target_collection"
