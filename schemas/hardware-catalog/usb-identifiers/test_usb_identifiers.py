"""Tests for the UAD USB Identifiers schema, normalizer, validator, and fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from usb_validator import UsbIdentifierStore  # noqa: E402

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.v1.json"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/hardware-catalog/usb-identifiers.json"


def test_usb_identifiers_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    props = schema["properties"]["usb_identity"]["properties"]
    assert props["canonical_identifier"]["pattern"] == "^[0-9a-f]{4}:[0-9a-f]{4}$"
    assert props["device_class_scope"]["enum"] == ["device", "interface_defined", "unresolved"]
    assert props["evidence"]["items"]["properties"]["rights"]["enum"] == [
        "cleared",
        "synthetic",
    ]


def test_usb_identifiers_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    store = UsbIdentifierStore()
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

        if "canonical_identifier" in expected:
            actual = (
                rec["canonical_identifier"]
                if "canonical_identifier" in rec
                else rec["usb_identity"]["canonical_identifier"]
            )
            assert actual == expected["canonical_identifier"], case_id
        if "usb_vendor_id" in expected:
            actual = (
                rec["usb_vendor_id"]
                if "usb_vendor_id" in rec
                else rec["usb_identity"]["usb_vendor_id"]
            )
            assert actual == expected["usb_vendor_id"], case_id
        if "usb_product_id" in expected:
            actual = (
                rec["usb_product_id"]
                if "usb_product_id" in rec
                else rec["usb_identity"]["usb_product_id"]
            )
            assert actual == expected["usb_product_id"], case_id
        if "bcd_device" in expected:
            actual = (
                rec["bcd_device"]
                if "bcd_device" in rec
                else rec["usb_identity"]["bcd_device"]
            )
            assert actual == expected["bcd_device"], case_id
        if "bcd_device_release" in expected:
            actual = (
                rec["bcd_device_release"]
                if "bcd_device_release" in rec
                else rec["usb_identity"]["bcd_device_release"]
            )
            assert actual == expected["bcd_device_release"], case_id
        if "class_fields" in expected:
            identity = rec.get("usb_identity", rec)
            for field, value in expected["class_fields"].items():
                assert identity[field] == value, case_id
        if "device_class_scope" in expected:
            identity = rec["usb_identity"]
            assert identity["device_class_scope"] == expected["device_class_scope"], case_id
        if "interface_contexts" in expected:
            identity = rec["usb_identity"]
            assert identity["interface_contexts"] == expected["interface_contexts"], case_id
        if "raw_evidence" in expected:
            actual = rec.get("raw_evidence") or rec["usb_identity"]["raw_evidence"]
            assert actual == expected["raw_evidence"], case_id
        if "claim_origins" in expected:
            identity = rec["usb_identity"]
            assert [c["claim_origin"] for c in identity["claims"]] == expected["claim_origins"], case_id

        if "distinct_model_from_case" in expected:
            other = results_by_case[expected["distinct_model_from_case"]]["record"]["usb_identity"]
            this = rec["usb_identity"]
            assert this["device_model_id"] != other["device_model_id"], case_id
        if "same_model_as_case" in expected:
            other = results_by_case[expected["same_model_as_case"]]["record"]["usb_identity"]
            this = rec["usb_identity"]
            assert this["device_model_id"] == other["device_model_id"], case_id


def test_negative_controls_reject_unit_serial_and_bus_port_keys() -> None:
    store = UsbIdentifierStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_usb_identity",
        "usb_vendor_id": "1d6b",
        "usb_product_id": "0003",
        "evidence": [
            {
                "kind": "usb_id_registry_snapshot",
                "source": "synthetic:usb-ids",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "claims": [],
    }
    for forbidden_key, dummy_value in (
        ("i_serial_number", "SYNTH-ISERIAL-NEG"),
        ("serial_number", "SYNTH-SN-NEG"),
        ("bus_number", 1),
        ("port_number", 2),
        ("device_path", "/dev/bus/usb/001/002"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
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
            "value": {"bus_port": "1-2.3"},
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
