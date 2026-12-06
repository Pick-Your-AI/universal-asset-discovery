"""Tests for the UAD Product Family Catalog contract (UAD-E08-WP03-T01).

Table-driven against the synthetic fixture
tests/fixtures/uad/hardware-catalog/product-family-catalog.json. Cases replay
in order against one shared store; cross-case directives (family_id_case,
same_family_id_as_case, distinct_family_from_case) resolve against earlier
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

from product_family_catalog import ProductFamilyCatalogStore  # noqa: E402

SCHEMA_PATH = MODULE_DIR / "schema.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "product-family-catalog.json"
)


def test_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    props = schema["properties"]["family"]["properties"]
    assert props["revision_status"]["enum"] == ["verified", "unresolved"]
    assert props["aliases"]["items"]["properties"]["alias_type"]["enum"] == ["marketing", "oem", "historical"]
    assert props["evidence"]["minItems"] == 1


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    store = ProductFamilyCatalogStore()
    families_by_case: dict[str, str] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        input_payload = dict(case["input"])
        # Resolve cross-case family id directives.
        if "family_id_case" in input_payload:
            input_payload["family_id"] = families_by_case[input_payload.pop("family_id_case")]
        if "other_family_id_case" in input_payload:
            input_payload["other_family_id"] = families_by_case[input_payload.pop("other_family_id_case")]

        result = store.apply(input_payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        record = result.get("record")
        if record is not None and expected.get("family_id_present"):
            assert isinstance(record, dict), case_id
        if "family_id_present" in expected and record:
            assert record["family"]["family_id"], case_id
            families_by_case[case_id] = record["family"]["family_id"]
        if "same_family_id_as_case" in expected:
            assert record["family"]["family_id"] == families_by_case[expected["same_family_id_as_case"]], case_id
        if "distinct_family_from_case" in expected:
            assert record["family"]["family_id"] != families_by_case[expected["distinct_family_from_case"]], case_id
        if "effective_names_count" in expected:
            assert len(record["family"]["effective_names"]) == expected["effective_names_count"], case_id
        if "microarchitecture" in expected:
            assert record["family"]["microarchitecture"] == expected["microarchitecture"], case_id
        if "revision_status" in expected:
            assert record["family"]["revision_status"] == expected["revision_status"], case_id
        if "spec_verification_states" in expected:
            states = [c["verification_state"] for c in record["family"]["spec_claims"]]
            assert states == expected["spec_verification_states"], case_id
        if "effective_name" in expected:
            assert isinstance(record, dict), case_id
            if "family" in record:
                assert record["family"]["effective_names"][0]["name"] == expected["effective_name"], case_id
            else:
                assert record["effective_name"] == expected["effective_name"], case_id
        if "aliases_count" in expected:
            assert len(record["family"]["aliases"]) == expected["aliases_count"], case_id
        if "alias_type" in expected:
            assert record["family"]["aliases"][0]["alias_type"] == expected["alias_type"], case_id
        if "relationship" in expected:
            assert result["link"]["relationship"] == expected["relationship"], case_id


def test_same_slug_two_manufacturers_never_share_identity() -> None:
    store = ProductFamilyCatalogStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_family",
        "family_slug": "shared-slug",
        "effective_name": "Shared Slug Series",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:family-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    first = store.apply({**base, "manufacturer_id": "mfr-synth-x"})
    second = store.apply({**base, "manufacturer_id": "mfr-synth-y"})
    assert first["disposition"] == "accepted"
    assert second["disposition"] == "accepted"
    first_id = first["record"]["family"]["family_id"]
    second_id = second["record"]["family"]["family_id"]
    assert first_id != second_id
    linked = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "link_families",
        "family_id": first_id,
        "other_family_id": second_id,
        "relationship": "rebrand",
        "recorded_at": "2026-02-01T00:00:00Z",
    })
    assert linked["disposition"] == "accepted"
    assert linked["link"]["family_id"] == first_id
    assert linked["link"]["other_family_id"] == second_id


def test_rename_keeps_id_stable_and_as_of_labels_switch() -> None:
    store = ProductFamilyCatalogStore()
    registered = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_family",
        "manufacturer_id": "mfr-synth-z",
        "family_slug": "renamed-family",
        "effective_name": "Old Name",
        "registered_at": "2026-01-01T00:00:00Z",
        "evidence": [{"source_id": "synthetic:family-registry", "recorded_at": "2026-01-01T00:00:00Z"}],
    })
    family_id = registered["record"]["family"]["family_id"]
    renamed = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "rename_family",
        "family_id": family_id,
        "new_effective_name": "New Name",
        "as_of": "2026-02-01T00:00:00Z",
    })
    assert renamed["disposition"] == "accepted"
    assert renamed["record"]["family"]["family_id"] == family_id
    before = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "family_as_of",
        "family_id": family_id,
        "at": "2026-01-15T00:00:00Z",
    })
    assert before["record"]["effective_name"] == "Old Name"
    after = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "family_as_of",
        "family_id": family_id,
        "at": "2026-03-01T00:00:00Z",
    })
    assert after["record"]["effective_name"] == "New Name"


def test_forbidden_unit_keys_refused_at_any_depth() -> None:
    store = ProductFamilyCatalogStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_family",
        "manufacturer_id": "mfr-synth-w",
        "family_slug": "leak-family",
        "effective_name": "Leak Family",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:family-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    for forbidden_key, value in (
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_number", "SYNTH-SN"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("installed_count", 2),
    ):
        result = store.apply({**base, forbidden_key: value})
        assert result["disposition"] == "refused", forbidden_key
        assert result["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in result["forbidden_fields"], forbidden_key

    unknown_op = store.apply({**base, "operation": "publish_source_bytes"})
    assert unknown_op["reason"] == "unknown_operation"
