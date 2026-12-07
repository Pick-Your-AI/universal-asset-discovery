"""Offline tests for the UAD Memory Catalog contract (UAD-E08-WP10-T01, #588).

Table-driven against tests/fixtures/uad/hardware-catalog/memory-catalog.json
plus unit tests for boundary, negative, and acceptance invariants:
* MT/s and MHz are distinct; mislabelled MHz is refused.
* Byte units are explicit; incompatible capacity units are refused.
* Unknown ECC stays unasserted.
* DDR DIMM, soldered memory, unresolved revisions, and curated publication.
* Zero stick serials, device/tenant keys, or unapproved source bytes.

Standard library only; Python 3.12+.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

_SPEC = importlib.util.spec_from_file_location(
    "e08_wp10_memory_catalog",
    MODULE_DIR / "e08_wp10_memory_catalog.py",
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

MemoryCatalogStore = _MOD.MemoryCatalogStore
validate_memory_record = _MOD.validate_memory_record

SCHEMA_PATH = MODULE_DIR / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "memory-catalog.json"
)


def _base_register_op(**overrides: object) -> dict:
    op = {
        "target_collection": "hardware_catalog",
        "operation": "register_memory_product",
        "manufacturer_id": "mfr-synth-test",
        "module_family": "synth-ddr5-test-family",
        "model_slug": "synth-ddr5-5600-32gib",
        "model_name": "Synth DDR5-5600 32GiB",
        "memory_technology": "DDR5",
        "form_factor": "UDIMM",
        "capacity": {
            "value": 32,
            "unit": "GiB",
            "verification_state": "verified",
        },
        "speed": {
            "transfer_rate": {
                "value": 5600,
                "unit": "MT/s",
                "verification_state": "verified",
            },
            "clock_frequency": {
                "value": 2800,
                "unit": "MHz",
                "verification_state": "verified",
            },
            "speed_grade_label": "DDR5-5600",
        },
        "evidence": [
            {
                "source_id": "synthetic:test-datasheet",
                "source_type": "vendor_datasheet",
                "recorded_at": "2026-01-10T00:00:00Z",
            }
        ],
        "licensing": {
          "license_state": "rights_cleared_synthetic",
          "rights_cleared": True,
          "provenance": {
              "source_id": "synthetic:test-datasheet",
              "source_type": "vendor_datasheet",
              "rights_basis": "synthetic_test_fixture",
              "recorded_at": "2026-01-10T00:00:00Z",
          },
        },
    }
    op.update(overrides)
    return op


def test_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    props = schema["properties"]["memory_product"]["properties"]
    assert props["canonical_class_id"]["const"] == "hw.class.memory.dram"
    assert props["entity_role"]["const"] == "constituent_component"
    assert props["speed"]["properties"]["transfer_rate"]["properties"]["unit"]["const"] == "MT/s"
    assert props["speed"]["properties"]["clock_frequency"]["properties"]["unit"]["const"] == "MHz"
    assert props["ecc_claim"]["properties"]["support"]["enum"] == [
        "ecc",
        "non_ecc",
        "on_die_ecc_only",
        "unknown",
    ]
    assert props["licensing"]["properties"]["source_bytes_published"]["const"] is False
    assert props["evidence"]["minItems"] == 1


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    store = MemoryCatalogStore()
    products_by_case: dict[str, str] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        payload = copy.deepcopy(case["input"])
        if "memory_product_id_case" in payload:
            payload["memory_product_id"] = products_by_case[payload.pop("memory_product_id_case")]

        result = store.apply(payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        record = result["record"]
        assert validate_memory_record(record) == [], case_id
        product = record["memory_product"]

        if expected.get("memory_product_id_present"):
            assert product["memory_product_id"], case_id
            products_by_case[case_id] = product["memory_product_id"]
        if "same_product_id_as_case" in expected:
            assert product["memory_product_id"] == products_by_case[expected["same_product_id_as_case"]], case_id
        if "canonical_class_id" in expected:
            assert product["canonical_class_id"] == expected["canonical_class_id"], case_id
        if "form_factor" in expected:
            assert product["form_factor"] == expected["form_factor"], case_id
        if "mounting_type" in expected:
            assert product["mounting_type"] == expected["mounting_type"], case_id
        if "revision_status" in expected:
            assert product["revision_status"] == expected["revision_status"], case_id
        if "capacity_bytes" in expected:
            assert product["capacity"]["capacity_bytes"] == expected["capacity_bytes"], case_id
        if "byte_base" in expected:
            assert product["capacity"]["byte_base"] == expected["byte_base"], case_id
        if "unit_standard" in expected:
            assert product["capacity"]["unit_standard"] == expected["unit_standard"], case_id
        if "transfer_rate_unit" in expected:
            assert product["speed"]["transfer_rate"]["unit"] == expected["transfer_rate_unit"], case_id
        if "clock_frequency_unit" in expected:
            assert product["speed"]["clock_frequency"]["unit"] == expected["clock_frequency_unit"], case_id
        if "clock_frequency_value" in expected:
            assert product["speed"]["clock_frequency"]["value"] == expected["clock_frequency_value"], case_id
        if "clock_frequency_verification_state" in expected:
            assert (
                product["speed"]["clock_frequency"]["verification_state"]
                == expected["clock_frequency_verification_state"]
            ), case_id
        if "ecc_support" in expected:
            assert product["ecc_claim"]["support"] == expected["ecc_support"], case_id
        if "ecc_asserted" in expected:
            assert product["ecc_claim"]["asserted"] == expected["ecc_asserted"], case_id
        if "ecc_verification_state" in expected:
            assert product["ecc_claim"]["verification_state"] == expected["ecc_verification_state"], case_id
        if "part_references_count" in expected:
            assert len(product["part_references"]) == expected["part_references_count"], case_id
        if "published" in expected:
            assert product["published"] is expected["published"], case_id
        if "curation_status" in expected:
            assert product["curation"]["curation_status"] == expected["curation_status"], case_id
        if "license_state" in expected:
            assert product["licensing"]["license_state"] == expected["license_state"], case_id
        if "rights_cleared" in expected:
            assert product["licensing"]["rights_cleared"] is expected["rights_cleared"], case_id


def test_mts_and_mhz_distinct_and_mislabelled_refused() -> None:
    store = MemoryCatalogStore()

    # Standard 1/3 rounding DDR rates (DDR4-2133 / 1066 MHz, DDR4-2666 / 1333 MHz) succeed
    r_2666 = store.apply(_base_register_op(
        model_slug="synth-ddr4-2666",
        memory_technology="DDR4",
        speed={
            "transfer_rate": {"value": 2666, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": {"value": 1333, "unit": "MHz", "verification_state": "verified"},
            "speed_grade_label": "DDR4-2666",
        },
    ))
    assert r_2666["disposition"] == "accepted"

    r_2133 = store.apply(_base_register_op(
        model_slug="synth-ddr4-2133",
        memory_technology="DDR4",
        speed={
            "transfer_rate": {"value": 2133, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": {"value": 1066, "unit": "MHz", "verification_state": "verified"},
            "speed_grade_label": "DDR4-2133",
        },
    ))
    assert r_2133["disposition"] == "accepted"

    # Mislabelled MHz in speed_grade_label or leading raw_notation is refused
    r_bad_label = store.apply(_base_register_op(
        model_slug="synth-ddr4-bad-label",
        memory_technology="DDR4",
        speed={
            "transfer_rate": {"value": 3200, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": {"value": 1600, "unit": "MHz", "verification_state": "verified"},
            "speed_grade_label": "DDR4-3200 MHz",
        },
    ))
    assert r_bad_label["disposition"] == "refused"
    assert r_bad_label["reason"] == "mislabelled_mhz_speed"

    r_bad_raw = store.apply(_base_register_op(
        model_slug="synth-ddr4-bad-raw",
        memory_technology="DDR4",
        speed={
            "transfer_rate": {"value": 3200, "unit": "MT/s", "verification_state": "verified"},
            "raw_notation": "3200 MHz DDR4",
        },
    ))
    assert r_bad_raw["disposition"] == "refused"
    assert r_bad_raw["reason"] == "mislabelled_mhz_speed"


def test_explicit_byte_units_and_incompatible_units_refused() -> None:
    store = MemoryCatalogStore()

    for idx, (val, unit, exp_bytes, exp_std, exp_base) in enumerate([
        (512, "MiB", 512 * 1024**2, "IEC_binary", 2),
        (1, "TiB", 1024**4, "IEC_binary", 2),
        (16, "GB", 16 * 1000**3, "SI_decimal", 10),
    ]):
        res = store.apply(_base_register_op(
            model_slug=f"synth-cap-ok-{idx}",
            capacity={"value": val, "unit": unit, "verification_state": "verified"},
        ))
        assert res["disposition"] == "accepted"
        cap = res["record"]["memory_product"]["capacity"]
        assert cap["capacity_bytes"] == exp_bytes
        assert cap["unit_standard"] == exp_std
        assert cap["byte_base"] == exp_base

    # Incompatible units: bit units, rate units, missing units, mismatched bytes
    for idx, bad_cap in enumerate([
        {"value": 16, "unit": "Gb"},
        {"value": 8, "unit": "Gibit"},
        {"value": 512, "unit": "Mb"},
        {"value": 3200, "unit": "MHz"},
        {"value": 32, "unit": None},
        {"value": 32},
        {"value": 32, "unit": "GiB", "byte_base": 10},
        {"value": 32, "unit": "GiB", "capacity_bytes": 32000000000},
    ]):
        res = store.apply(_base_register_op(
            model_slug=f"synth-cap-bad-{idx}",
            capacity=bad_cap,
        ))
        assert res["disposition"] == "refused"
        assert res["reason"] == "incompatible_capacity_unit"

    # Invalid numeric values (bool, <= 0, NaN, inf)
    for idx, bad_val in enumerate([0, -16, True, float("nan"), float("inf")]):
        res = store.apply(_base_register_op(
            model_slug=f"synth-cap-num-{idx}",
            capacity={"value": bad_val, "unit": "GiB", "verification_state": "verified"},
        ))
        assert res["disposition"] == "refused"
        assert res["reason"] == "invalid_capacity"


def test_unknown_ecc_remains_unasserted() -> None:
    store = MemoryCatalogStore()

    res = store.apply(_base_register_op(model_slug="synth-ecc-omitted"))
    assert res["disposition"] == "accepted"
    assert res["record"]["memory_product"]["ecc_claim"] == {
        "support": "unknown",
        "asserted": False,
        "verification_state": "unknown",
    }

    for idx, bad_ecc in enumerate([
        {"support": "unknown", "asserted": True},
        {"support": "unknown", "verification_state": "verified"},
        {"support": "ecc", "asserted": False, "verification_state": "verified"},
        {"support": "ecc", "verification_state": "unknown"},
        "ecc",
    ]):
        bad = store.apply(_base_register_op(
            model_slug=f"synth-ecc-bad-{idx}",
            ecc_claim=bad_ecc,
        ))
        assert bad["disposition"] == "refused"
        assert bad["reason"] == "invalid_ecc_claim"


def test_soldered_and_dimm_form_factor_boundaries() -> None:
    store = MemoryCatalogStore()

    soldered = store.apply(_base_register_op(
        model_slug="synth-lpddr5-pkg",
        memory_technology="LPDDR5",
        form_factor="soldered_on_package",
        speed={
            "transfer_rate": {"value": 6400, "unit": "MT/s", "verification_state": "verified"},
            "clock_frequency": {"value": 3200, "unit": "MHz", "verification_state": "verified"},
        },
    ))
    assert soldered["disposition"] == "accepted"
    assert soldered["record"]["memory_product"]["mounting_type"] == "soldered"

    bad_dimm_soldered = store.apply(_base_register_op(
        model_slug="synth-bad-dimm-soldered",
        form_factor="UDIMM",
        mounting_type="soldered",
    ))
    assert bad_dimm_soldered["disposition"] == "refused"
    assert bad_dimm_soldered["reason"] == "incompatible_form_factor_mounting"


def test_negative_boundaries_and_validation_errors() -> None:
    store = MemoryCatalogStore()

    # Duplicate product
    first = store.apply(_base_register_op(model_slug="synth-dup"))
    assert first["disposition"] == "accepted"
    dup = store.apply(_base_register_op(model_slug="synth-dup"))
    assert dup == {"disposition": "refused", "reason": "duplicate_memory_product"}

    # Missing evidence / bad license / unknown product / unknown op
    no_ev = store.apply(_base_register_op(model_slug="synth-no-ev", evidence=[]))
    assert no_ev["reason"] == "missing_evidence"

    bad_lic = store.apply(_base_register_op(
        model_slug="synth-bad-lic",
        licensing={
            "license_state": "restricted_scrape",
            "rights_cleared": False,
            "provenance": {
                "source_id": "synthetic:scrape",
                "source_type": "html",
                "rights_basis": "restricted",
                "recorded_at": "2026-01-10T00:00:00Z",
            },
        },
    ))
    assert bad_lic["reason"] == "unapproved_source_bytes_or_license"

    unknown_pub = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_memory_product",
        "memory_product_id": "00000000-0000-0000-0000-000000000000",
        "curated_by": "synthetic:curator",
        "curation_status": "curated",
        "curated_at": "2026-02-01T00:00:00Z",
    })
    assert unknown_pub["reason"] == "unknown_memory_product"

    unknown_op = store.apply({"target_collection": "hardware_catalog", "operation": "drop_table"})
    assert unknown_op["reason"] == "unknown_operation"

    # Direct record validator catches tampered records
    tampered = copy.deepcopy(first["record"])
    tampered["memory_product"]["serial_number"] = "SYNTH-LEAK"
    errs = validate_memory_record(tampered)
    assert any("forbidden keys" in e for e in errs)
