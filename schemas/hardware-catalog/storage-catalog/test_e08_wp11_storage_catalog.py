"""Offline tests for UAD Storage Catalog v1 (UAD-E08-WP11-T01, #589).

Table-driven against tests/fixtures/uad/hardware-catalog/storage-catalog.json
and extended with boundary, negative, capacity-rounding, firmware-revision,
and collection-isolation tests. Standard library only; Python 3.12+.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

MODULE_PATH = MODULE_DIR / "e08_wp11_storage_catalog.py"
SPEC = importlib.util.spec_from_file_location("e08_wp11_storage_catalog", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
STORAGE_MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = STORAGE_MOD
SPEC.loader.exec_module(STORAGE_MOD)

StorageCatalogStore = STORAGE_MOD.StorageCatalogStore
find_forbidden_keys = STORAGE_MOD.find_forbidden_keys
validate_capacity = STORAGE_MOD.validate_capacity
validate_record = STORAGE_MOD.validate_record

SCHEMA_PATH = MODULE_DIR / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "storage-catalog.json"
)


def _base_register(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "target_collection": "hardware_catalog",
        "operation": "register_product",
        "manufacturer_id": "mfr-synth-storage",
        "family_id": "family-synth-nvme-pro",
        "model_slug": "synthdrive-base",
        "effective_name": "SynthDrive Base 1TB",
        "registered_at": "2026-01-10T00:00:00Z",
        "protocol": "nvme",
        "bus_interface": "pcie",
        "form_factor": "m2_2280",
        "media_type": "ssd_nand",
        "capacity": {
            "advertised_value": "1",
            "advertised_unit": "TB",
            "capacity_standard": "si_decimal",
            "advertised_bytes": 1_000_000_000_000,
        },
        "license_state": "rights_cleared_synthetic",
        "evidence": [
            {
                "source_id": "synthetic:storage-datasheet",
                "source_type": "vendor_datasheet",
                "license_state": "rights_cleared_synthetic",
                "recorded_at": "2026-01-10T00:00:00Z",
            }
        ],
    }
    payload.update(overrides)
    return payload


def test_schema_v1_contract_structure() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    prod_props = schema["properties"]["product"]["properties"]
    assert prod_props["interface"]["properties"]["protocol"]["enum"] == [
        "nvme",
        "sata",
        "sas",
        "scsi",
        "usb_uas",
        "unknown",
    ]
    assert "m2_2280" in prod_props["form_factor"]["enum"]
    assert prod_props["capacity"]["properties"]["capacity_standard"]["enum"] == [
        "si_decimal",
        "iec_binary",
    ]
    assert prod_props["published"]["type"] == "boolean"
    assert find_forbidden_keys(schema) == []


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    store = StorageCatalogStore()
    products_by_case: dict[str, str] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "product_id_case" in payload:
            payload["product_id"] = products_by_case[payload.pop("product_id_case")]

        result = store.apply(payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        record = result["record"]
        assert validate_record(record) == [], case_id
        prod = record["product"]

        if expected.get("product_id_present"):
            assert prod["product_id"], case_id
            products_by_case[case_id] = prod["product_id"]
        if "distinct_product_from_case" in expected:
            assert prod["product_id"] != products_by_case[expected["distinct_product_from_case"]], case_id
        if "same_product_id_as_case" in expected:
            assert prod["product_id"] == products_by_case[expected["same_product_id_as_case"]], case_id
        if "protocol" in expected:
            assert prod["interface"]["protocol"] == expected["protocol"], case_id
        if "bus_interface" in expected:
            assert prod["interface"]["bus_interface"] == expected["bus_interface"], case_id
        if "form_factor" in expected:
            assert prod["form_factor"] == expected["form_factor"], case_id
        if "advertised_bytes" in expected:
            assert prod["capacity"]["advertised_bytes"] == expected["advertised_bytes"], case_id
        if "exact_label" in expected:
            assert prod["capacity"]["exact_label"] == expected["exact_label"], case_id
        if "revision_status" in expected:
            assert prod["revision_status"] == expected["revision_status"], case_id
        if "published" in expected:
            assert prod["published"] == expected["published"], case_id
        if "license_state" in expected:
            assert prod["license_state"] == expected["license_state"], case_id
        if "curation_status" in expected:
            assert prod["curation"]["curation_status"] == expected["curation_status"], case_id
        if "spec_verification_states" in expected:
            assert [c["verification_state"] for c in prod["spec_claims"]] == expected[
                "spec_verification_states"
            ], case_id
        if "revision_claims_count" in expected:
            assert len(prod["revision_claims"]) == expected["revision_claims_count"], case_id


def test_nvme_and_sata_distinguished_independently_of_form_factor() -> None:
    store = StorageCatalogStore()
    m2_nvme = store.apply(_base_register(model_slug="combo-900", protocol="nvme", bus_interface="pcie", form_factor="m2_2280"))
    m2_sata = store.apply(_base_register(model_slug="combo-900", protocol="sata", bus_interface="sata", form_factor="m2_2280"))
    u2_nvme = store.apply(_base_register(model_slug="combo-900", protocol="nvme", bus_interface="pcie", form_factor="u2"))
    d25_sata = store.apply(_base_register(model_slug="combo-900", protocol="sata", bus_interface="sata", form_factor="2_5_inch"))
    m2_unknown = store.apply(_base_register(model_slug="combo-900", protocol="unknown", bus_interface="unknown", form_factor="m2_2280"))

    ids = [r["record"]["product"]["product_id"] for r in (m2_nvme, m2_sata, u2_nvme, d25_sata, m2_unknown)]
    assert len(set(ids)) == 5
    assert len(store.find_products(form_factor="m2_2280")) == 3
    assert len(store.find_products(protocol="nvme")) == 2
    assert len(store.find_products(protocol="sata")) == 2
    assert m2_unknown["record"]["product"]["interface"]["protocol"] == "unknown"


def test_multiple_decimal_capacities_and_iec_vs_si_boundaries() -> None:
    store = StorageCatalogStore()
    capacities = [
        ("500", "GB", "si_decimal", 500_000_000_000, "500 GB"),
        ("512", "GB", "si_decimal", 512_000_000_000, "512 GB"),
        ("1", "TB", "si_decimal", 1_000_000_000_000, "1 TB"),
        ("1.024", "TB", "si_decimal", 1_024_000_000_000, "1.024 TB"),
        ("1.92", "TB", "si_decimal", 1_920_000_000_000, "1.92 TB"),
        ("1", "TiB", "iec_binary", 1_099_511_627_776, "1 TiB"),
    ]
    seen_ids: set[str] = set()
    for val, unit, std, total_bytes, label in capacities:
        res = store.apply(
            _base_register(
                capacity={
                    "advertised_value": val,
                    "advertised_unit": unit,
                    "capacity_standard": std,
                    "advertised_bytes": total_bytes,
                }
            )
        )
        assert res["disposition"] == "accepted", label
        cap = res["record"]["product"]["capacity"]
        assert cap["exact_label"] == label
        assert cap["advertised_bytes"] == total_bytes
        seen_ids.add(res["record"]["product"]["product_id"])
    assert len(seen_ids) == len(capacities)


@pytest.mark.parametrize(
    ("bad_capacity", "expected_reason"),
    [
        ("not-a-dict", "invalid_capacity_shape"),
        ({"advertised_value": 1.92, "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 1_920_000_000_000}, "float_capacity_rejected"),
        ({"advertised_value": True, "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "invalid_capacity_shape"),
        ({"advertised_value": "0", "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 0}, "invalid_capacity_shape"),
        ({"advertised_value": "~2", "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 2_000_000_000_000}, "invalid_capacity_shape"),
        ({"advertised_value": "1.9", "advertised_unit": "TB", "capacity_standard": "si_decimal", "advertised_bytes": 1_920_000_000_000}, "capacity_rounding_mismatch"),
        ({"advertised_value": "931.32", "advertised_unit": "GB", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "capacity_rounding_mismatch"),
        ({"advertised_value": "1000", "advertised_unit": "GiB", "capacity_standard": "si_decimal", "advertised_bytes": 1_000_000_000_000}, "ambiguous_capacity_unit"),
        ({"advertised_value": "1", "advertised_unit": "TB", "capacity_standard": "iec_binary", "advertised_bytes": 1_000_000_000_000}, "ambiguous_capacity_unit"),
        ({"advertised_value": "0.5", "advertised_unit": "B", "capacity_standard": "si_decimal", "advertised_bytes": 1}, "invalid_capacity_shape"),
        ({"advertised_value": "1", "advertised_unit": "TB", "capacity_standard": "si_decimal"}, "invalid_capacity_shape"),
    ],
)
def test_capacity_validation_negative_and_rounding_cases(bad_capacity: object, expected_reason: str) -> None:
    norm, err = validate_capacity(bad_capacity)
    assert norm is None
    assert err == expected_reason


def test_firmware_and_revision_claims_windows_and_parallel_sources() -> None:
    store = StorageCatalogStore()
    reg = store.apply(_base_register(hardware_revision="REV-A1"))
    product_id = reg["record"]["product"]["product_id"]
    assert reg["record"]["product"]["revision_status"] == "verified"

    c1 = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_revision_claim",
        "product_id": product_id,
        "claim": {
            "claim_id": "fw-1",
            "revision_scope": "firmware_revision",
            "revision_id": "FW-100",
            "claim_kind": "erratum",
            "field": "nvme_log_page_erratum",
            "value": "fixed_in_fw_100",
            "unit": None,
            "verification_state": "verified",
            "license_state": "rights_cleared_synthetic",
            "source_id": "synthetic:vendor-errata",
            "recorded_at": "2026-01-12T00:00:00Z",
            "valid_from": "2026-01-01",
            "valid_until": "2026-06-01",
            "curated": True,
        },
    })
    assert c1["disposition"] == "accepted"

    c2 = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_revision_claim",
        "product_id": product_id,
        "claim": {
            "claim_id": "fw-2",
            "revision_scope": "firmware_revision",
            "revision_id": "FW-200",
            "claim_kind": "spec_delta",
            "field": "sustained_write_mbps",
            "value": None,
            "unit": "MB/s",
            "verification_state": "unknown",
            "license_state": "unknown_license",
            "source_id": "synthetic:third-party-note",
            "recorded_at": "2026-06-15T00:00:00Z",
            "valid_from": "2026-06-01",
            "valid_until": None,
        },
    })
    assert c2["disposition"] == "accepted"
    assert c2["record"]["product"]["revision_claims"][1]["published_claim"] is False

    in_jan = store.revision_claims_for(product_id, revision_scope="firmware_revision", at="2026-02-01")
    assert [c["revision_id"] for c in in_jan] == ["FW-100"]
    in_jul = store.revision_claims_for(product_id, revision_scope="firmware_revision", at="2026-07-01")
    assert [c["revision_id"] for c in in_jul] == ["FW-200"]
    assert store.revision_claims_for("00000000-0000-0000-0000-000000000000") == []


def test_forbidden_keys_nested_licensing_and_refusals() -> None:
    store = StorageCatalogStore()
    nested_health = _base_register(
        spec_claims=[
            {
                "field": "rated_temp",
                "value": {"temperature_c": 42},
                "unit": "C",
                "verification_state": "unverified",
            }
        ]
    )
    res_health = store.apply(nested_health)
    assert res_health["disposition"] == "refused"
    assert res_health["reason"] == "forbidden_live_health_data"
    assert res_health["forbidden_fields"] == ["temperature_c"]

    nested_serial = _base_register(
        part_references=[
            {
                "part_number": "SYNTH-PN-1",
                "source_id": "synthetic:ds",
                "recorded_at": "2026-01-10T00:00:00Z",
                "unit_serial": "SYNTH-UNIT-99",
            }
        ]
    )
    res_serial = store.apply(nested_serial)
    assert res_serial["disposition"] == "refused"
    assert res_serial["reason"] == "forbidden_unit_or_tenant_identifier"

    source_bytes = _base_register(
        evidence=[
            {
                "source_id": "synthetic:ds",
                "source_type": "vendor_datasheet",
                "license_state": "rights_cleared_synthetic",
                "recorded_at": "2026-01-10T00:00:00Z",
                "publish_source_bytes": True,
            }
        ]
    )
    res_bytes = store.apply(source_bytes)
    assert res_bytes["disposition"] == "refused"
    assert res_bytes["reason"] == "unapproved_source_bytes"

    restricted = _base_register(license_state="restricted_scrape")
    assert store.apply(restricted)["reason"] == "unapproved_license_state"

    no_ev = _base_register(evidence=[])
    assert store.apply(no_ev)["reason"] == "missing_evidence"

    reg = store.apply(_base_register())
    pid = reg["record"]["product"]["product_id"]
    part_res = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_part_reference",
        "product_id": pid,
        "part_number": "SYNTH-PN-ADDED",
        "source_id": "synthetic:oem-catalog",
        "recorded_at": "2026-01-15T00:00:00Z",
    })
    assert part_res["disposition"] == "accepted"
    assert len(part_res["record"]["product"]["part_references"]) == 1

    assert store.apply({"operation": "unknown_op"})["reason"] == "unknown_operation"
    assert store.apply({"operation": "publish_product", "product_id": "missing"})["reason"] == "unknown_product"

    broken = copy.deepcopy(reg["record"])
    broken["product"]["published"] = True
    assert any("curation" in err for err in validate_record(broken))
