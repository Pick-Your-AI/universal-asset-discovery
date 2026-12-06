"""Tests for the UAD SKU Catalog contract (UAD-E08-WP05-T01, #530).

Table-driven against the synthetic fixture
tests/fixtures/uad/hardware-catalog/sku-catalog.json, plus targeted positive,
negative, boundary, and replay tests. Standard library only; Python 3.12+.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "hardware-catalog").is_dir(), "repo root resolution is off"

_SPEC = importlib.util.spec_from_file_location(
    "e08_sku_catalog",
    MODULE_DIR / "e08_sku_catalog.py",
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

SkuCatalogStore = _MOD.SkuCatalogStore
normalize_sku_code = _MOD.normalize_sku_code

SCHEMA_PATH = MODULE_DIR / "sku-catalog.v1.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "sku-catalog.json"
)


def test_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["collection"]["const"] == "hardware_catalog"
    props = schema["properties"]["sku"]["properties"]
    assert props["published"]["type"] == "boolean"
    assert props["curation"]["properties"]["curation_status"]["enum"] == ["curated", "disputed"]
    assert props["license_state"]["enum"] == [
        "unverified",
        "verified",
        "cleared",
        "proprietary",
        "open",
        "unknown",
    ]
    assert props["evidence"]["minItems"] == 1
    assert props["evidence"]["items"]["properties"]["rights"]["enum"] == [
        "cleared",
        "synthetic",
        "not_cleared",
        "unknown",
    ]


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    store = SkuCatalogStore()
    skus_by_case: dict[str, dict[str, str]] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        input_payload = dict(case["input"])
        if "sku_id_case" in input_payload:
            input_payload["sku_id"] = skus_by_case[input_payload.pop("sku_id_case")]["sku_id"]

        result = store.apply(input_payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        if "sku_count" in expected:
            assert len(result["sku_ids"]) == expected["sku_count"], case_id
            assert len(set(result["sku_ids"])) == expected["sku_count"], case_id
            continue

        if "match_outcome" in expected:
            match = result["match"]
            assert match["outcome"] == expected["match_outcome"], case_id
            assert match["reason"] == expected["match_reason"], case_id
            if "whitespace_normalized" in expected:
                assert match["whitespace_normalized"] == expected["whitespace_normalized"], case_id
            if "matched_sku_case" in expected:
                target = skus_by_case[expected["matched_sku_case"]]
                assert match["sku_id"] == target["sku_id"], case_id
                assert match["model_id"] == target["model_id"], case_id
            else:
                assert match["sku_id"] is None, case_id
                assert match["model_id"] is None, case_id
            continue

        record = result.get("record")
        assert isinstance(record, dict), case_id
        sku = record["sku"]
        if "sku_id_present" in expected:
            assert sku["sku_id"], case_id
            skus_by_case[case_id] = {"sku_id": sku["sku_id"], "model_id": sku["model_id"]}
        if "same_model_as_case" in expected:
            assert sku["model_id"] == skus_by_case[expected["same_model_as_case"]]["model_id"], case_id
        if "distinct_sku_from_case" in expected:
            assert sku["sku_id"] != skus_by_case[expected["distinct_sku_from_case"]]["sku_id"], case_id
        if "published" in expected:
            assert sku["published"] == expected["published"], case_id
        if "license_state" in expected:
            assert sku["license_state"] == expected["license_state"], case_id
        if "curation_status" in expected:
            assert sku["curation"]["curation_status"] == expected["curation_status"], case_id
        if "spec_verification_states" in expected:
            states = [c["verification_state"] for c in sku["spec_claims"]]
            assert states == expected["spec_verification_states"], case_id


def test_multiple_skus_same_model_distinct_variants_not_collapsed() -> None:
    store = SkuCatalogStore()
    model_id = "9a4b1c7d-2e5f-4a8b-9c3d-6f1e8a2b0099"
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_sku",
        "model_id": model_id,
        "sku_code": "SYNTH-WORKSTATION-900",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:oem-matrix", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    us_16g = store.apply({**base, "market": "US", "capacity": "16GB", "oem_channel": "retail"})
    eu_16g = store.apply({**base, "market": "EU", "capacity": "16GB", "oem_channel": "retail"})
    us_32g = store.apply({**base, "market": "US", "capacity": "32GB", "oem_channel": "retail"})
    us_oem = store.apply({**base, "market": "US", "capacity": "16GB", "oem_channel": "oem-partner", "bundle_qualifier": "dock-bundle"})

    for res in (us_16g, eu_16g, us_32g, us_oem):
        assert res["disposition"] == "accepted"

    ids = {r["record"]["sku"]["sku_id"] for r in (us_16g, eu_16g, us_32g, us_oem)}
    assert len(ids) == 4

    ambiguous = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "SYNTH-WORKSTATION-900",
    })
    assert ambiguous["match"]["outcome"] == "ambiguous"
    assert set(ambiguous["match"]["candidates"]) == ids

    disambiguated = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "SYNTH-WORKSTATION-900",
        "market": "EU",
        "capacity": "16GB",
    })
    assert disambiguated["match"]["outcome"] == "exact"
    assert disambiguated["match"]["sku_id"] == eu_16g["record"]["sku"]["sku_id"]


def test_replay_known_whitespace_regional_suffix_and_random_unit() -> None:
    store = SkuCatalogStore()
    reg = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_sku",
        "model_id": "9a4b1c7d-2e5f-4a8b-9c3d-6f1e8a2b0100",
        "sku_code": "SYNTH 8800 PRO-US",
        "market": "US",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:sku-feed", "recorded_at": "2026-01-10T00:00:00Z"}],
    })
    assert reg["disposition"] == "accepted"
    sku_id = reg["record"]["sku"]["sku_id"]

    # 1. Known SKU
    known = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "SYNTH 8800 PRO-US",
    })
    assert known["match"]["outcome"] == "exact"
    assert known["match"]["whitespace_normalized"] is False
    assert known["match"]["sku_id"] == sku_id

    # 2. Whitespace change (leading/trailing + collapsed internal spaces)
    ws_change = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "  synth   8800\tpro-us  ",
    })
    assert ws_change["match"]["outcome"] == "exact"
    assert ws_change["match"]["whitespace_normalized"] is True
    assert ws_change["match"]["sku_id"] == sku_id

    # 3. Regional suffix (-EU instead of -US) never collapsed
    regional_suffix = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "SYNTH 8800 PRO-EU",
    })
    assert regional_suffix["match"]["outcome"] == "unknown"
    assert regional_suffix["match"]["sku_id"] is None

    # 4. Random unit identifier
    random_unit = store.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_sku",
        "sku_code": "RND-UNIT-9921-PLACEHOLDER",
    })
    assert random_unit["match"]["outcome"] == "unknown"
    assert random_unit["match"]["sku_id"] is None


def test_serial_listing_misuse_and_forbidden_keys_refused() -> None:
    store = SkuCatalogStore()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "register_sku",
        "model_id": "9a4b1c7d-2e5f-4a8b-9c3d-6f1e8a2b0200",
        "sku_code": "SYNTH-SAFE-SKU-1",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:sku-feed", "recorded_at": "2026-01-10T00:00:00Z"}],
    }

    for bad_sku in ("SN-SYNTH-001", "SERIAL:99120", "LISTING-ID-4410", "AUCTION-7721", "OFFER_1234"):
        res = store.apply({**base, "sku_code": bad_sku})
        assert res["disposition"] == "refused", bad_sku
        assert res["reason"] == "serial_or_listing_id_misuse", bad_sku

    for forbidden_key, value in (
        ("serial_number", "SYNTH-SN"),
        ("listing_id", "SYNTH-LISTING"),
        ("marketplace_listing_id", "SYNTH-MKT-LISTING"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("installed_count", 3),
        ("raw_source_bytes", "c3ludGhldGlj"),
        ("publish_source_bytes", "c3ludGhldGlj"),
    ):
        res = store.apply({**base, forbidden_key: value})
        assert res["disposition"] == "refused", forbidden_key
        assert res["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in res["forbidden_fields"], forbidden_key


def test_boundary_validation_and_unapproved_rights() -> None:
    store = SkuCatalogStore()
    assert store.apply("not-a-dict")["reason"] == "invalid_operation_shape"  # type: ignore[arg-type]
    assert store.apply({"operation": "unknown_op"})["reason"] == "unknown_operation"
    assert store.apply({"operation": "resolve_sku", "sku_code": "   "})["reason"] == "invalid_lookup_shape"
    assert store.apply({"operation": "list_model_skus", "model_id": ""})["reason"] == "invalid_lookup_shape"

    bad_license = store.apply({
        "operation": "register_sku",
        "model_id": "m-1",
        "sku_code": "SYNTH-LIC-1",
        "registered_at": "2026-01-10T00:00:00Z",
        "license_state": "magic",
        "evidence": [{"source_id": "synthetic:s", "recorded_at": "2026-01-10T00:00:00Z"}],
    })
    assert bad_license["reason"] == "invalid_sku_shape"

    bad_evidence = store.apply({
        "operation": "register_sku",
        "model_id": "m-1",
        "sku_code": "SYNTH-EV-1",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:s", "recorded_at": "2026-01-10"}],
    })
    assert bad_evidence["reason"] == "invalid_evidence_shape"

    assert normalize_sku_code("  synth-a  b ") == "SYNTH-A B"
