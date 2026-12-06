"""Tests for the UAD Product Model Catalog contract (UAD-E08-WP04-T01).

Table-driven against the synthetic fixture
tests/fixtures/uad/hardware-catalog/product-model-catalog.json. Cases replay
in order against one shared store; cross-case directives (model_id_case,
same_model_id_as_case, distinct_model_from_case) resolve against earlier
case results. Standard library only; Python 3.12+.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

from product_model_catalog import ProductModelCatalogStore  # noqa: E402

SCHEMA_PATH = MODULE_DIR / "model-catalog.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "product-model-catalog.json"
)


def test_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    props = schema["properties"]["model"]["properties"]
    assert props["published"]["type"] == "boolean"
    assert props["curation"]["properties"]["curation_status"]["enum"] == ["curated", "disputed"]
    assert props["aliases"]["items"]["properties"]["alias_type"]["enum"] == ["oem", "regional", "marketing", "historical"]
    assert props["evidence"]["minItems"] == 1


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    store = ProductModelCatalogStore()
    models_by_case: dict[str, str] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        input_payload = dict(case["input"])
        if "model_id_case" in input_payload:
            input_payload["model_id"] = models_by_case[input_payload.pop("model_id_case")]

        result = store.apply(input_payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        record = result.get("record")
        if record is not None and any(
            key in expected for key in (
                "model_id_present", "same_model_id_as_case", "distinct_model_from_case",
                "published", "curation_status", "spec_verification_states",
                "part_references_count", "regional_names_count", "aliases_count",
                "alias_type",
            )
        ):
            assert isinstance(record, dict), case_id
        if "model_id_present" in expected:
            assert isinstance(record, dict), case_id
            assert record["model"]["model_id"], case_id
            models_by_case[case_id] = record["model"]["model_id"]
        if "same_model_id_as_case" in expected:
            assert record["model"]["model_id"] == models_by_case[expected["same_model_id_as_case"]], case_id
        if "distinct_model_from_case" in expected:
            assert record["model"]["model_id"] != models_by_case[expected["distinct_model_from_case"]], case_id
        if "published" in expected:
            assert record["model"]["published"] == expected["published"], case_id
        if "curation_status" in expected:
            assert record["model"]["curation"]["curation_status"] == expected["curation_status"], case_id
        if "spec_verification_states" in expected:
            states = [c["verification_state"] for c in record["model"]["spec_claims"]]
            assert states == expected["spec_verification_states"], case_id
        if "part_references_count" in expected:
            assert len(record["model"]["part_references"]) == expected["part_references_count"], case_id
        if "regional_names_count" in expected:
            assert len(record["model"]["regional_names"]) == expected["regional_names_count"], case_id
        if "aliases_count" in expected:
            assert len(record["model"]["aliases"]) == expected["aliases_count"], case_id
        if "alias_type" in expected:
            assert record["model"]["aliases"][0]["alias_type"] == expected["alias_type"], case_id


def test_same_plain_label_across_families_stays_separate() -> None:
    store = ProductModelCatalogStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_model",
        "manufacturer_id": "mfr-synth-a",
        "model_slug": "shared-label",
        "effective_name": "Shared Label Model",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:model-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    first = store.apply({**base, "family_id": "family-synth-x"})
    second = store.apply({**base, "family_id": "family-synth-y"})
    assert first["disposition"] == "accepted"
    assert second["disposition"] == "accepted"
    first_id = first["record"]["model"]["model_id"]
    second_id = second["record"]["model"]["model_id"]
    assert first_id != second_id


def test_oem_relabel_and_regional_name_never_create_identity() -> None:
    store = ProductModelCatalogStore()
    registered = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_model",
        "manufacturer_id": "mfr-synth-a",
        "family_id": "family-synth-a1",
        "model_slug": "relabel-model",
        "effective_name": "Relabel Model",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:model-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    })
    model_id = registered["record"]["model"]["model_id"]
    oem = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_alias",
        "model_id": model_id,
        "alias": "OEM Brand Variant",
        "alias_type": "oem",
        "source_id": "synthetic:oem-catalog",
        "recorded_at": "2026-01-20T00:00:00Z",
    })
    assert oem["disposition"] == "accepted"
    assert oem["record"]["model"]["model_id"] == model_id
    regional = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "record_regional_name",
        "model_id": model_id,
        "name": "Relabel Model (JP Edition)",
        "region": "jp",
        "source_id": "synthetic:regional-listing",
        "recorded_at": "2026-01-21T00:00:00Z",
    })
    assert regional["disposition"] == "accepted"
    assert regional["record"]["model"]["model_id"] == model_id
    assert len(store.models) == 1


def test_published_records_carry_curated_source_and_status() -> None:
    store = ProductModelCatalogStore()
    registered = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_model",
        "manufacturer_id": "mfr-synth-a",
        "family_id": "family-synth-a1",
        "model_slug": "curated-model",
        "effective_name": "Curated Model",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:model-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    })
    model_id = registered["record"]["model"]["model_id"]
    assert registered["record"]["model"]["published"] is False
    refused = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_model",
        "model_id": model_id,
    })
    assert refused["reason"] == "curation_required"
    published = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "publish_model",
        "model_id": model_id,
        "curated_by": "synthetic:curator-team",
        "curation_status": "curated",
        "curated_at": "2026-02-01T00:00:00Z",
    })
    assert published["disposition"] == "accepted"
    assert published["record"]["model"]["published"] is True
    assert published["record"]["model"]["curation"]["curated_by"] == "synthetic:curator-team"


def test_forbidden_unit_keys_refused_at_any_depth() -> None:
    store = ProductModelCatalogStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_model",
        "manufacturer_id": "mfr-synth-a",
        "family_id": "family-synth-a1",
        "model_slug": "leak-probe",
        "effective_name": "Leak Probe",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:model-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    for forbidden_key, value in (
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_number", "SYNTH-SN"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("installed_count", 2),
        ("raw_source_bytes", "c3ludGhldGlj"),
    ):
        result = store.apply({**base, forbidden_key: value})
        assert result["disposition"] == "refused", forbidden_key
        assert result["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in result["forbidden_fields"], forbidden_key

    unknown_op = store.apply({**base, "operation": "merge_by_text"})
    assert unknown_op["reason"] == "unknown_operation"
