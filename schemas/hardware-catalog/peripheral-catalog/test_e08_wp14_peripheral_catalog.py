"""Offline tests for the UAD Peripheral Catalog contract (UAD-E08-WP14-T01, #592).

Validates schema.v1.json, replays tests/fixtures/uad/hardware-catalog/peripheral-catalog.json,
verifies doc/fixture parity, and exercises positive, negative, and boundary cases.
Standard library only (Python 3.12+); 100% offline; zero real device/unit data.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = HERE / "e08_wp14_peripheral_catalog.py"
_SPEC = importlib.util.spec_from_file_location("e08_wp14_peripheral_catalog", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

PeripheralCatalogStore = _MOD.PeripheralCatalogStore
DEVICE_CLASS_TO_CANONICAL = _MOD.DEVICE_CLASS_TO_CANONICAL
VALID_TRANSPORTS = _MOD.VALID_TRANSPORTS
APPROVED_LICENSE_STATES = _MOD.APPROVED_LICENSE_STATES

SCHEMA_PATH = HERE / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "peripheral-catalog.json"
)
SPEC_DOC_PATH = REPO_ROOT / "docs" / "planning" / "hardware-catalog" / "peripheral-catalog.md"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _assert_conforms_to_peripheral_schema(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Verify a registered record conforms strictly to schema.v1.json."""
    assert set(record.keys()) == set(schema["required"])
    assert record["contract_version"] == "1.0.0"
    assert record["collection"] == "hardware_catalog"

    p_schema = schema["properties"]["peripheral"]
    p = record["peripheral"]
    assert set(p.keys()) == set(p_schema["required"])
    p_props = p_schema["properties"]

    if p["peripheral_product_id"] is not None:
        assert UUID_RE.fullmatch(p["peripheral_product_id"])
    assert p["taxonomy_revision"] in p_props["taxonomy_revision"]["enum"]
    assert p["device_class"] in p_props["device_class"]["enum"]
    assert isinstance(p["canonical_class_id"], str) and p["canonical_class_id"]
    assert p["classification_state"] in p_props["classification_state"]["enum"]
    assert isinstance(p["raw_class_input"], str)
    assert p["transport"] in p_props["transport"]["enum"]
    assert isinstance(p["identifier_namespace"], str) and p["identifier_namespace"]
    assert isinstance(p["canonical_identifier"], str) and p["canonical_identifier"]
    assert p["identifier_sharing"] in p_props["identifier_sharing"]["enum"]
    assert p["model_resolution"] in p_props["model_resolution"]["enum"]
    assert p["revision_status"] in p_props["revision_status"]["enum"]

    if p["usb_descriptor"] is not None:
        u_schema = p_props["usb_descriptor"]
        u = p["usb_descriptor"]
        assert set(u.keys()) == set(u_schema["required"])
        assert re.fullmatch(r"^[0-9a-f]{4}$", u["usb_vendor_id"])
        assert re.fullmatch(r"^[0-9a-f]{4}$", u["usb_product_id"])
        assert u["device_class_scope"] in u_schema["properties"]["device_class_scope"]["enum"]

    for iface in p["interfaces"]:
        assert set(iface.keys()) == set(p_props["interfaces"]["items"]["required"])
        assert isinstance(iface["interface_number"], int) and 0 <= iface["interface_number"] <= 255
        assert re.fullmatch(r"^[0-9a-f]{2}$", iface["interface_class"])

    assert isinstance(p["evidence"], list) and len(p["evidence"]) >= 1
    ev_schema = p_props["evidence"]["items"]
    for ev in p["evidence"]:
        assert set(ev.keys()) == set(ev_schema["required"])
        assert ev["rights"] in ev_schema["properties"]["rights"]["enum"]
        assert ev["license_state"] in ev_schema["properties"]["license_state"]["enum"]
        assert ev["source_bytes_published"] is False


def test_schema_contract_structure() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    p_props = schema["properties"]["peripheral"]["properties"]
    assert set(p_props["device_class"]["enum"]) == set(DEVICE_CLASS_TO_CANONICAL.keys())
    assert set(p_props["transport"]["enum"]) == set(VALID_TRANSPORTS)
    assert set(p_props["evidence"]["items"]["properties"]["license_state"]["enum"]) == set(
        APPROVED_LICENSE_STATES
    )
    assert p_props["evidence"]["items"]["properties"]["source_bytes_published"]["const"] is False


def test_spec_doc_covers_all_fixture_cases() -> None:
    fixture_bytes = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(fixture_bytes).hexdigest()
    assert len(digest) == 64

    fixture = json.loads(fixture_bytes.decode("utf-8"))
    doc_text = SPEC_DOC_PATH.read_text(encoding="utf-8")
    for case in fixture["cases"]:
        assert case["case_id"] in doc_text, f"{case['case_id']} missing from spec doc"


def test_e08_wp14_peripheral_catalog_fixture_cases() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    store = PeripheralCatalogStore()
    product_ids_by_case: dict[str, str] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        payload = dict(case["input"])
        if "peripheral_product_id_case" in payload:
            payload["peripheral_product_id"] = product_ids_by_case[
                payload.pop("peripheral_product_id_case")
            ]

        res = store.apply(payload)
        expected = case["expected"]
        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
            if "field" in expected:
                assert res.get("field") == expected["field"], case_id
            continue

        assert res["collection"] == "hardware_catalog", case_id

        if "resolution" in res:
            resolution = res["resolution"]
            for key in (
                "outcome",
                "model_resolution",
                "reason_code",
                "identifier_shared",
            ):
                if key in expected:
                    assert resolution[key] == expected[key], case_id
            if expected.get("resolved_product_null"):
                assert resolution["peripheral_product_id"] is None, case_id
            if "resolved_product_case" in expected:
                assert (
                    resolution["peripheral_product_id"]
                    == product_ids_by_case[expected["resolved_product_case"]]
                ), case_id
            if "candidate_count" in expected:
                assert len(resolution["candidate_product_ids"]) == expected["candidate_count"], case_id
            if "matched_interfaces_count" in expected:
                assert (
                    len(resolution["matched_interfaces"]) == expected["matched_interfaces_count"]
                ), case_id
            continue

        record = res["record"]
        _assert_conforms_to_peripheral_schema(record, schema)
        p = record["peripheral"]

        if expected.get("product_id_present"):
            assert p["peripheral_product_id"] is not None, case_id
            product_ids_by_case[case_id] = p["peripheral_product_id"]
        if expected.get("product_id_null"):
            assert p["peripheral_product_id"] is None, case_id
        if "same_product_as_case" in expected:
            assert p["peripheral_product_id"] == product_ids_by_case[
                expected["same_product_as_case"]
            ], case_id
        if "distinct_product_from_case" in expected:
            assert p["peripheral_product_id"] != product_ids_by_case[
                expected["distinct_product_from_case"]
            ], case_id
        for key in (
            "canonical_identifier",
            "device_class",
            "canonical_class_id",
            "classification_state",
            "transport",
            "identifier_namespace",
            "identifier_sharing",
            "model_resolution",
            "revision_status",
        ):
            if key in expected:
                assert p[key] == expected[key], case_id
        if "device_class_scope" in expected:
            assert p["usb_descriptor"]["device_class_scope"] == expected["device_class_scope"], case_id
        if "bcd_device_release" in expected:
            assert p["usb_descriptor"]["bcd_device_release"] == expected["bcd_device_release"], case_id
        if "interfaces_count" in expected:
            assert len(p["interfaces"]) == expected["interfaces_count"], case_id
        if "spec_verification_states" in expected:
            assert [
                s["verification_state"] for s in p["spec_claims"]
            ] == expected["spec_verification_states"], case_id
        if "rebrand_attributions_count" in expected:
            assert len(p["rebrand_attributions"]) == expected["rebrand_attributions_count"], case_id
        if "issuer_ids" in expected:
            assert [e["issuer_id"] for e in p["evidence"]] == expected["issuer_ids"], case_id


def _base_evidence(issuer_id: str = "issuer:synthetic-usb-if") -> list[dict[str, Any]]:
    return [
        {
            "issuer_id": issuer_id,
            "kind": "usb_descriptor_spec",
            "source": "synthetic:usb-if/test-fixture",
            "rights": "synthetic",
            "license_state": "rights_cleared_synthetic",
            "terms": None,
            "retrieved_at": "2026-02-01T00:00:00Z",
        }
    ]


def test_composite_usb_interfaces_never_split_product() -> None:
    store = PeripheralCatalogStore()
    r1 = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_peripheral",
        "device_class": "composite_peripheral",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "1111",
        "b_device_class": "00",
        "interfaces": [
            {"interface_number": 0, "interface_class": "03", "interface_role": "hid_keyboard"}
        ],
        "vendor_id": "mfr-synth-1",
        "vendor_model": "CompositeDeck",
        "evidence": _base_evidence(),
    })
    pid = r1["record"]["peripheral"]["peripheral_product_id"]

    # Adding duplicate + new interface merges cleanly into the exact same product
    r2 = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "attach_interfaces",
        "peripheral_product_id": pid,
        "interfaces": [
            {"interface_number": 0, "interface_class": "03", "interface_role": "hid_keyboard"},
            {"interface_number": 1, "interface_class": "09", "interface_role": "usb_hub"},
        ],
        "evidence": _base_evidence("issuer:synthetic-hub-audit"),
    })
    assert r2["disposition"] == "accepted"
    assert r2["record"]["peripheral"]["peripheral_product_id"] == pid
    assert len(r2["record"]["peripheral"]["interfaces"]) == 2
    assert len(store.products) == 1


def test_shared_identifier_unknown_model_remains_unresolved() -> None:
    store = PeripheralCatalogStore()
    store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_peripheral",
        "device_class": "mouse",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "2222",
        "identifier_sharing": "shared",
        "vendor_id": "mfr-synth-rf",
        "vendor_model": "Model One",
        "evidence": _base_evidence(),
    })
    # Registering an unknown model on the same shared identifier stays unresolved
    unknown_reg = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_peripheral",
        "device_class": "wireless_receiver",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "2222",
        "identifier_sharing": "shared",
        "vendor_model": None,
        "evidence": _base_evidence(),
    })
    assert unknown_reg["disposition"] == "accepted"
    assert unknown_reg["record"]["peripheral"]["model_resolution"] == "unresolved"
    assert unknown_reg["record"]["peripheral"]["peripheral_product_id"] is None

    # Resolving without model on a shared identifier stays unresolved even with 1 registered model
    res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_peripheral",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "2222",
    })
    assert res["resolution"]["outcome"] == "unresolved"
    assert res["resolution"]["reason_code"] == "shared_identifier_unknown_model"
    assert res["resolution"]["peripheral_product_id"] is None


def test_rebranded_accessory_distinct_issuer_evidence() -> None:
    store = PeripheralCatalogStore()
    orig = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_peripheral",
        "device_class": "dock",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "3333",
        "vendor_id": "mfr-synth-oem",
        "vendor_model": "OEM-Dock-1",
        "evidence": [
            {
                "issuer_id": "issuer:synthetic-oem",
                "kind": "vendor_datasheet",
                "source": "synthetic:oem/dock-1",
                "rights": "cleared",
                "license_state": "rights_cleared_open_spec",
                "terms": "Open Spec v1",
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
    })
    pid = orig["record"]["peripheral"]["peripheral_product_id"]
    rebrand = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_rebrand_attribution",
        "peripheral_product_id": pid,
        "brand_vendor_id": "mfr-synth-retail",
        "brand_vendor_name": "SynthRetail",
        "brand_model_name": "Retail Dock Ultra",
        "relationship": "oem_rebrander",
        "recorded_at": "2026-02-02T00:00:00Z",
        "evidence": [
            {
                "issuer_id": "issuer:synthetic-retailer",
                "kind": "oem_rebrand_attestation",
                "source": "synthetic:retail/dock-ultra",
                "rights": "cleared",
                "license_state": "rights_cleared_mit",
                "terms": "MIT Attribution v1",
                "retrieved_at": "2026-02-02T00:00:00Z",
            }
        ],
    })
    assert rebrand["disposition"] == "accepted"
    issuers = [ev["issuer_id"] for ev in rebrand["record"]["peripheral"]["evidence"]]
    assert issuers == ["issuer:synthetic-oem", "issuer:synthetic-retailer"]
    assert all(ev["source_bytes_published"] is False for ev in rebrand["record"]["peripheral"]["evidence"])


def test_resolve_is_read_only_and_handles_missing_and_mismatch() -> None:
    store = PeripheralCatalogStore()
    snapshot_before = (len(store.products), len(store.unresolved_entries))
    missing = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_peripheral",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "9999",
    })
    assert missing["resolution"]["outcome"] == "unresolved"
    assert missing["resolution"]["reason_code"] == "no_matching_product"
    assert (len(store.products), len(store.unresolved_entries)) == snapshot_before

    store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_peripheral",
        "device_class": "keyboard",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "4444",
        "vendor_id": "mfr-synth-1",
        "vendor_model": "KeyPro",
        "hardware_revision": "rev-1",
        "evidence": _base_evidence(),
    })
    rev_mismatch = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_peripheral",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "4444",
        "hardware_revision": "rev-2",
    })
    assert rev_mismatch["resolution"]["outcome"] == "unresolved"
    assert rev_mismatch["resolution"]["reason_code"] == "revision_mismatch"


def test_negative_boundaries_and_validation_refusals() -> None:
    store = PeripheralCatalogStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_peripheral",
        "device_class": "keyboard",
        "transport": "usb",
        "usb_vendor_id": "cafe",
        "usb_product_id": "5555",
        "vendor_id": "mfr-synth-1",
        "vendor_model": "BoundaryBoard",
        "evidence": _base_evidence(),
    }

    # Forbidden unit/serial/bus-port/tenant keys
    for key in (
        "serial_number",
        "i_serial_number",
        "bus_number",
        "port_number",
        "usb_path",
        "sysfs_path",
        "device_id",
        "tenant_id",
        "installed_at",
        "serial_custom_tag",
    ):
        res = store.apply({**base, key: "SYNTH-PLACEHOLDER"})
        assert res["disposition"] == "refused", key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", key

    # Validation edge cases
    assert store.apply({**base, "usb_product_id": "0000"})["reason"] == "invalid_usb_product_identifier:zero_pid"
    assert store.apply({**base, "usb_vendor_id": "zzzz"})["reason"] == "invalid_usb_hex_field:usb_vendor_id"
    assert store.apply({**base, "bcd_device": "12345"})["reason"] == "invalid_usb_hex_field:bcd_device"
    assert store.apply({**base, "transport": "carrier_pigeon"})["reason"] == "invalid_transport"
    assert store.apply({**base, "taxonomy_revision": "9.9.9"})["reason"] == "unknown_taxonomy_revision"
    assert store.apply({**base, "device_class": 123})["reason"] == "invalid_device_class"
    assert store.apply({**base, "vendor_id": None})["reason"] == "missing_vendor_for_model"
    assert store.apply({**base, "hardware_revision": None, "revision_status": "verified"})["reason"] == "invalid_revision_state"
    assert store.apply({**base, "interfaces": [{"interface_number": 256, "interface_class": "03"}]})["reason"] == "invalid_interface_descriptor"
    assert store.apply({**base, "interfaces": [{"interface_number": True, "interface_class": "03"}]})["reason"] == "invalid_interface_descriptor"
    assert store.apply({**base, "evidence": []})["reason"] == "missing_rights_evidence"
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "attach_interfaces",
        "peripheral_product_id": "00000000-0000-4000-8000-000000000000",
        "interfaces": [{"interface_number": 0, "interface_class": "03"}],
        "evidence": _base_evidence(),
    })["reason"] == "unknown_peripheral_product"
    assert store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_rebrand_attribution",
        "peripheral_product_id": "00000000-0000-4000-8000-000000000000",
        "brand_vendor_id": "v",
        "brand_model_name": "m",
        "relationship": "oem_rebrander",
        "recorded_at": "2026-02-01T00:00:00Z",
        "evidence": _base_evidence(),
    })["reason"] == "unknown_peripheral_product"
