"""Tests for the UAD Hardware Taxonomy schema, validator, Decision 5A rules, and fixtures."""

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
    mod_name = "uad_hardware_taxonomy_validator"
    spec = importlib.util.spec_from_file_location(mod_name, _HERE / "validator.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_validator = _load_validator()
classify_hardware_item = _validator.classify_hardware_item
load_taxonomy = _validator.load_taxonomy

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.v1.json"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/hardware-catalog/hardware-taxonomy.json"


def test_hardware_taxonomy_schema_and_vocabulary() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    assert schema["properties"]["seed_licensing"]["properties"]["source_bytes_published"]["const"] is False

    taxonomy = load_taxonomy()
    assert set(taxonomy["revisions"].keys()) == {"1.0.0", "1.1.0"}
    assert taxonomy["decision_5a_seed_rules"]["forbid_raw_source_bytes"] is True


def test_hardware_taxonomy_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    results_by_case: dict[str, dict] = {}
    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        res = classify_hardware_item(case["input"])
        results_by_case[case_id] = res

        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "accepted":
            rec = res["record"]
            assert rec["collection"] == "hardware_catalog", case_id
            assert rec["taxonomy_revision"] == expected["taxonomy_revision"], case_id
            assert rec["canonical_class_id"] == expected["canonical_class_id"], case_id
            assert rec["entity_role"] == expected["entity_role"], case_id
            assert rec["classification_state"] == expected["classification_state"], case_id
            assert rec["seed_licensing"]["rights_cleared"] is True, case_id
            assert rec["seed_licensing"]["source_bytes_published"] is False, case_id

            if "display_label" in expected:
                assert rec["display_label"] == expected["display_label"], case_id
            if "revision_status" in expected:
                assert rec["product_record"]["revision_status"] == expected["revision_status"], case_id
            if "revision_id" in expected:
                assert rec["product_record"]["revision_id"] == expected["revision_id"], case_id
            if "constituent_count" in expected:
                assert (
                    len(rec["product_record"]["constituent_components"])
                    == expected["constituent_count"]
                ), case_id
            if "raw_class_input" in expected:
                assert rec["raw_class_input"] == expected["raw_class_input"], case_id
            if "same_class_id_as_case" in expected:
                other = results_by_case[expected["same_class_id_as_case"]]["record"]
                assert rec["canonical_class_id"] == other["canonical_class_id"], case_id


def test_negative_controls_reject_serials_device_uuids_and_tenants() -> None:
    base = {
        "target_collection": "hardware_catalog",
        "taxonomy_revision": "1.1.0",
        "raw_class_input": "cpu",
        "manufacturer_ns": "synth.cpu.vendor-a",
        "model_code": "EXAMPLE-CPU-A-8C",
        "seed_licensing": {
            "license_state": "rights_cleared_synthetic",
            "rights_cleared": True,
            "provenance": {
                "source_id": "seed-5a-cpu-001",
                "source_type": "synthetic_seed",
                "rights_basis": "Decision 5A rights-cleared synthetic CPU seed",
                "recorded_at": "2026-02-01T00:00:00Z",
            },
        },
    }
    for forbidden_key, dummy_value in (
        ("serial_number", "SYNTH-SN-999"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
    ):
        payload = {**base, forbidden_key: dummy_value}
        res = classify_hardware_item(payload)
        assert res["disposition"] == "refused", forbidden_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in res["forbidden_fields"], forbidden_key

    # Also reject nested forbidden fields inside spec_claims
    nested_payload = {
        **base,
        "spec_claims": [
            {
                "field": "unit_check",
                "value": {"serial_number": "SYNTH-NESTED-SN"},
                "verification_state": "unverified",
            }
        ],
    }
    nested_res = classify_hardware_item(nested_payload)
    assert nested_res["disposition"] == "refused"
    assert nested_res["reason"] == "forbidden_unit_or_tenant_identifier"
