"""Tests for the UAD PCI Identifiers schema, normalizer, validator, and fixtures."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[2]
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


def _load_validator():
    mod_name = "uad_pci_identifiers_validator"
    spec = importlib.util.spec_from_file_location(mod_name, _HERE / "validator.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PciIdentifierStore = _load_validator().PciIdentifierStore

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.v1.json"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/hardware-catalog/pci-identifiers.json"


def test_pci_identifiers_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    props = schema["properties"]["pci_identity"]["properties"]
    assert props["canonical_identifier"]["pattern"] == (
        "^[0-9a-f]{4}:[0-9a-f]{4}(?::[0-9a-f]{4}:[0-9a-f]{4})?$"
    )
    assert props["revision_status"]["enum"] == ["evidenced", "unresolved"]
    assert props["evidence"]["items"]["properties"]["rights"]["enum"] == [
        "cleared",
        "synthetic",
    ]


def test_pci_identifiers_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    store = PciIdentifierStore()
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
                else rec["pci_identity"]["canonical_identifier"]
            )
            assert actual == expected["canonical_identifier"], case_id
        if "pci_vendor_id" in expected:
            actual = (
                rec["pci_vendor_id"]
                if "pci_vendor_id" in rec
                else rec["pci_identity"]["pci_vendor_id"]
            )
            assert actual == expected["pci_vendor_id"], case_id
        if "pci_device_id" in expected:
            actual = (
                rec["pci_device_id"]
                if "pci_device_id" in rec
                else rec["pci_identity"]["pci_device_id"]
            )
            assert actual == expected["pci_device_id"], case_id
        if "subsystem_null" in expected:
            identity = rec["pci_identity"]
            assert identity["pci_subsystem_vendor_id"] is None, case_id
            assert identity["pci_subsystem_device_id"] is None, case_id
        if "revision_status" in expected:
            identity = rec["pci_identity"]
            assert identity["revision_status"] == expected["revision_status"], case_id
        if "revision_id" in expected:
            actual = rec.get("revision_id") if "revision_id" in rec else rec["pci_identity"]["revision_id"]
            assert actual == expected["revision_id"], case_id
        if "raw_evidence" in expected:
            actual = rec.get("raw_evidence") or rec["pci_identity"]["raw_evidence"]
            assert actual == expected["raw_evidence"], case_id
        if "claim_origins" in expected:
            identity = rec["pci_identity"]
            assert [c["claim_origin"] for c in identity["claims"]] == expected["claim_origins"], case_id

        if "distinct_model_from_case" in expected:
            other = results_by_case[expected["distinct_model_from_case"]]["record"]["pci_identity"]
            this = rec["pci_identity"]
            assert this["device_model_id"] != other["device_model_id"], case_id
        if "same_model_as_case" in expected:
            other = results_by_case[expected["same_model_as_case"]]["record"]["pci_identity"]
            this = rec["pci_identity"]
            assert this["device_model_id"] == other["device_model_id"], case_id


def test_negative_controls_reject_unit_device_and_serial_keys() -> None:
    store = PciIdentifierStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_pci_identity",
        "pci_vendor_id": "10de",
        "pci_device_id": "0010",
        "evidence": [
            {
                "kind": "pci_id_registry_snapshot",
                "source": "synthetic:pci-ids",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
    }
    for forbidden_key, dummy_value in (
        ("serial_number", "SYNTH-SN-NEG"),
        ("unit_serial", "SYNTH-UNIT-NEG"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("mac_address", "02:00:00:00:00:01"),
        ("asset_tag", "SYNTH-TAG-01"),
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
            "value": {"serial_number": "SYNTH-NESTED-SN"},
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
