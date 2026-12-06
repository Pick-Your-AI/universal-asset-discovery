"""Tests for the UAD Manufacturer Catalog schema, resolver, and fixtures."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

_HERE = Path(__file__).resolve().parent
ROOT = _HERE.parents[2]
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))


def _load_resolver():
    mod_name = "uad_manufacturer_catalog_resolver"
    spec = importlib.util.spec_from_file_location(mod_name, _HERE / "resolver.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


ManufacturerCatalogStore = _load_resolver().ManufacturerCatalogStore

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.v1.json"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/hardware-catalog/manufacturer-catalog.json"


def test_manufacturer_catalog_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    mfg_props = schema["properties"]["manufacturer"]["properties"]
    assert set(mfg_props["id_namespaces"]["items"]["properties"]["kind"]["enum"]) == {
        "pci_vendor_id",
        "usb_vid",
        "smbios_manufacturer",
    }
    assert set(mfg_props["aliases"]["items"]["properties"]["alias_type"]["enum"]) == {
        "legal",
        "brand",
    }
    assert set(
        mfg_props["ownership_events"]["items"]["properties"]["event_type"]["enum"]
    ) == {
        "initial_registration",
        "acquisition",
        "transfer",
        "spin_off",
        "joint_branding",
        "oem_branding",
    }
    assert set(
        mfg_props["claims"]["items"]["properties"]["claim_origin"]["enum"]
    ) == {"submitted", "observed", "inferred"}
    assert set(
        schema["properties"]["device_model_attribution"]["properties"]["relationship"][
            "enum"
        ]
    ) == {"original_designer", "oem_rebrander"}


def test_manufacturer_catalog_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    store = ManufacturerCatalogStore()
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
            continue

        rec = res["record"]
        assert rec["collection"] == "hardware_catalog", case_id
        mfg = rec["manufacturer"]

        if "verification_status" in expected:
            assert mfg["namespace_verification"]["status"] == expected["verification_status"], case_id
        if "normalized_short_name" in expected:
            assert mfg["normalized_short_name"] == expected["normalized_short_name"], case_id
        if "claim_origins" in expected:
            observed_origins = [c["claim_origin"] for c in mfg["claims"]]
            assert observed_origins == expected["claim_origins"], case_id
        if "distinct_publisher_from_case" in expected:
            other_mfg = results_by_case[expected["distinct_publisher_from_case"]]["record"][
                "manufacturer"
            ]
            assert mfg["manufacturer_id"] != other_mfg["manufacturer_id"], case_id
        if "same_publisher_as_case" in expected:
            other_mfg = results_by_case[expected["same_publisher_as_case"]]["record"]["manufacturer"]
            assert mfg["manufacturer_id"] == other_mfg["manufacturer_id"], case_id
        if "same_normalized_name_as_case" in expected:
            other_mfg = results_by_case[expected["same_normalized_name_as_case"]]["record"][
                "manufacturer"
            ]
            assert mfg["normalized_short_name"] == other_mfg["normalized_short_name"], case_id
            assert mfg["manufacturer_id"] != other_mfg["manufacturer_id"], case_id
        if "alias_count" in expected:
            assert len(mfg["aliases"]) == expected["alias_count"], case_id
        if "alias_types" in expected:
            assert [a["alias_type"] for a in mfg["aliases"]] == expected["alias_types"], case_id
        if "alias_origins" in expected:
            assert [a["claim_origin"] for a in mfg["aliases"]] == expected["alias_origins"], case_id
        if "ownership_event_count" in expected:
            assert len(mfg["ownership_events"]) == expected["ownership_event_count"], case_id
        if "model_title" in expected:
            attr = rec["device_model_attribution"]
            assert attr is not None, case_id
            assert attr["model_title"] == expected["model_title"], case_id
            assert attr["relationship"] == expected["relationship"], case_id
            if "distinct_model_from_case" in expected:
                other_attr = results_by_case[expected["distinct_model_from_case"]]["record"][
                    "device_model_attribution"
                ]
                assert attr["device_model_id"] != other_attr["device_model_id"], case_id
            if "rebranded_from_case" in expected:
                other_attr = results_by_case[expected["rebranded_from_case"]]["record"][
                    "device_model_attribution"
                ]
                assert attr["rebranded_from_device_model_id"] == other_attr["device_model_id"], case_id


def test_negative_controls_reject_serials_uuids_and_tenants() -> None:
    store = ManufacturerCatalogStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_manufacturer",
        "display_name": "Negative Test Vendor",
        "id_namespaces": [{"kind": "pci_vendor_id", "value": "7c8d"}],
        "aliases": [],
        "namespace_verification": {"status": "unverified", "verified_at": None, "evidence": []},
        "ownership_events": [],
        "claims": [],
    }
    for forbidden_key, dummy_value in (
        ("serial_number", "SYNTH-SN-NEG"),
        ("unit_serial", "SYNTH-UNIT-SN-NEG"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("installed_at", "2026-02-01T00:00:00Z"),
    ):
        res = store.apply({**base, forbidden_key: dummy_value})
        assert res["disposition"] == "refused", forbidden_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in res["forbidden_fields"], forbidden_key

    wrong_col = store.apply({**base, "target_collection": "user_data"})
    assert wrong_col["disposition"] == "refused"
    assert wrong_col["reason"] == "forbidden_target_collection"
