"""Tests for the UAD Publisher Catalog schema, resolver, and fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from publisher_resolver import PublisherCatalogStore  # noqa: E402

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.v1.json"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/software-catalog/publisher-catalog.json"


def test_publisher_catalog_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "software_catalog"
    pub_props = schema["properties"]["publisher"]["properties"]
    assert set(pub_props["roles"]["items"]["enum"]) == {"author", "packager", "distributor"}
    assert set(pub_props["claims"]["items"]["properties"]["claim_origin"]["enum"]) == {
        "submitted",
        "observed",
        "inferred",
    }


def test_publisher_catalog_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    store = PublisherCatalogStore()
    results_by_case: dict[str, dict] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        res = store.apply(case["input"])
        results_by_case[case_id] = res

        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "accepted":
            rec = res["record"]
            assert rec["collection"] == "software_catalog", case_id
            pub = rec["publisher"]

            if "verification_status" in expected:
                assert pub["namespace_verification"]["status"] == expected["verification_status"], case_id
            if "claim_origins" in expected:
                observed_origins = [c["claim_origin"] for c in pub["claims"]]
                assert observed_origins == expected["claim_origins"], case_id
            if "distinct_publisher_from_case" in expected:
                other_pub = results_by_case[expected["distinct_publisher_from_case"]]["record"][
                    "publisher"
                ]["publisher_id"]
                assert pub["publisher_id"] != other_pub, case_id
            if "same_publisher_as_case" in expected:
                other_pub = results_by_case[expected["same_publisher_as_case"]]["record"][
                    "publisher"
                ]["publisher_id"]
                assert pub["publisher_id"] == other_pub, case_id
            if "ownership_event_count" in expected:
                assert len(pub["ownership_events"]) == expected["ownership_event_count"], case_id
            if "product_title" in expected:
                attr = rec["product_attribution"]
                assert attr is not None, case_id
                assert attr["product_title"] == expected["product_title"], case_id
                assert attr["relationship"] == expected["relationship"], case_id
                if "distinct_product_from_case" in expected:
                    other_attr = results_by_case[expected["distinct_product_from_case"]]["record"][
                        "product_attribution"
                    ]
                    assert attr["product_id"] != other_attr["product_id"], case_id
                    assert attr["forked_from_product_id"] == other_attr["product_id"], case_id


def test_negative_controls_reject_installations_serials_uuids_and_tenants() -> None:
    store = PublisherCatalogStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_publisher",
        "display_name": "Negative Test Pub",
        "ecosystem": "pypi",
        "namespace": "pypi:neg-test",
        "roles": ["author"],
        "namespace_verification": {"status": "unverified", "verified_at": None, "evidence": []},
        "ownership_events": [],
        "claims": [],
    }
    for forbidden_key, dummy_value in (
        ("serial_number", "SYNTH-SN-NEG"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("installed_at", "2026-02-01T00:00:00Z"),
        ("installed_count", 3),
        ("serial_note", "SYNTH-SERIAL-SUBSTRING-KEY"),
    ):
        res = store.apply({**base, forbidden_key: dummy_value})
        assert res["disposition"] == "refused", forbidden_key
        assert res["reason"] == "forbidden_installation_or_tenant_data", forbidden_key
        assert forbidden_key in res["forbidden_fields"], forbidden_key

    # Also refuse targeting user_data or hardware_catalog from publisher catalog writer
    wrong_col = store.apply({**base, "target_collection": "user_data"})
    assert wrong_col["disposition"] == "refused"
    assert wrong_col["reason"] == "forbidden_target_collection"
