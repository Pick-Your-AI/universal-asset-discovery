"""Tests for the UAD Software Product Catalog contract (UAD-E10-WP02-T01).

Table-driven against the synthetic fixture
tests/fixtures/uad/software-catalog/software-product-catalog.json. Cases
replay in order against one shared store; cross-case directives
(product_id_case, derived_from_case, same_product_id_as_case,
distinct_product_from_case) resolve against earlier case results.
Standard library only; Python 3.12+.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "schemas" / "software-catalog").is_dir(), "repo root resolution is off"

from software_product_catalog import (  # noqa: E402
    SoftwareProductCatalogStore,
    _product_id,
)

SCHEMA_PATH = MODULE_DIR / "software-product-catalog.schema.json"
FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "software-catalog" / "software-product-catalog.json"
)


def test_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["properties"]["collection"]["const"] == "software_catalog"
    props = schema["properties"]["product"]["properties"]
    assert props["product_kind"]["enum"] == ["upstream_project", "fork", "distribution"]
    assert props["lineage"]["properties"]["relationship"]["enum"] == ["fork", "repack", "distribution"]
    assert props["claims"]["items"]["properties"]["claim_origin"]["enum"] == ["submitted", "observed", "inferred"]
    assert props["evidence"]["minItems"] == 1


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    store = SoftwareProductCatalogStore()
    products_by_case: dict[str, str] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        input_payload = dict(case["input"])
        if "derived_from_case" in input_payload:
            input_payload["derived_from"] = products_by_case[input_payload.pop("derived_from_case")]
        if "product_id_case" in input_payload:
            input_payload["product_id"] = products_by_case[input_payload.pop("product_id_case")]

        result = store.apply(input_payload)
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert result.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        record = result.get("record")
        if record is None:
            raise AssertionError(f"{case_id}: accepted result has no record")
        if "product_id_present" in expected:
            assert record["product"]["product_id"], case_id
            products_by_case[case_id] = record["product"]["product_id"]
        if "product_kind" in expected:
            assert record["product"]["product_kind"] == expected["product_kind"], case_id
        if "license_states" in expected:
            states = [c["verification_state"] for c in record["product"]["license_claims"]]
            assert states == expected["license_states"], case_id
        if "distinct_product_from_case" in expected:
            assert record["product"]["product_id"] != products_by_case[expected["distinct_product_from_case"]], case_id
        if "same_product_id_as_case" in expected:
            assert record["product"]["product_id"] == products_by_case[expected["same_product_id_as_case"]], case_id
        if "lineage_relationship" in expected:
            assert record["product"]["lineage"]["relationship"] == expected["lineage_relationship"], case_id
        if expected.get("no_lineage"):
            assert record["product"]["lineage"] is None, case_id
        if "claim_origins" in expected:
            origins = [c["claim_origin"] for c in record["product"]["claims"]]
            assert origins == expected["claim_origins"], case_id


def test_upstream_fork_and_repack_have_distinct_durable_identity() -> None:
    store = SoftwareProductCatalogStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_product",
        "publisher_id": "pub-synth-a",
        "product_slug": "lineage-probe",
        "title": "Lineage Probe",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:product-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    upstream = store.apply({**base, "product_kind": "upstream_project"})
    upstream_id = upstream["record"]["product"]["product_id"]
    fork = store.apply({
        **base, "product_kind": "fork", "title": "Lineage Probe Fork",
        "derived_from": upstream_id, "relationship": "fork",
        "registered_at": "2026-01-11T00:00:00Z",
        "evidence": [{"source_id": "synthetic:fork-registry", "recorded_at": "2026-01-11T00:00:00Z"}],
    })
    repack = store.apply({
        **base, "product_kind": "distribution", "title": "Lineage Probe Repack",
        "derived_from": upstream_id, "relationship": "repack",
        "registered_at": "2026-01-12T00:00:00Z",
        "evidence": [{"source_id": "synthetic:distro-registry", "recorded_at": "2026-01-12T00:00:00Z"}],
    })
    fork_id = fork["record"]["product"]["product_id"]
    repack_id = repack["record"]["product"]["product_id"]
    assert len({upstream_id, fork_id, repack_id}) == 3
    assert fork["record"]["product"]["lineage"]["derived_from"] == upstream_id
    assert repack["record"]["product"]["lineage"]["derived_from"] == upstream_id


def test_self_lineage_refused() -> None:
    store = SoftwareProductCatalogStore()
    own_id = _product_id("pub-synth-self", "self-probe", "fork")
    result = store.apply({
        "target_collection": "software_catalog",
        "operation": "register_product",
        "publisher_id": "pub-synth-self",
        "product_slug": "self-probe",
        "title": "Self Probe",
        "product_kind": "fork",
        "derived_from": own_id,
        "relationship": "fork",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:product-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    })
    assert result["disposition"] == "refused"
    assert result["reason"] == "self_lineage_refused"


def test_no_user_install_state_in_software_catalog() -> None:
    store = SoftwareProductCatalogStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_product",
        "publisher_id": "pub-synth-a",
        "product_slug": "install-probe",
        "title": "Install Probe",
        "registered_at": "2026-01-10T00:00:00Z",
        "evidence": [{"source_id": "synthetic:product-registry", "recorded_at": "2026-01-10T00:00:00Z"}],
    }
    for forbidden_key, value in (
        ("installed_at", "2026-01-10T00:00:00Z"),
        ("installation_id", "install-synth-1"),
        ("device_id", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_number", "SYNTH-SN"),
        ("installed_count", 1),
    ):
        result = store.apply({**base, forbidden_key: value})
        assert result["disposition"] == "refused", forbidden_key
        assert result["reason"] == "forbidden_installation_or_tenant_data", forbidden_key
        assert forbidden_key in result["forbidden_fields"], forbidden_key

    unknown_op = store.apply({**base, "operation": "record_installation"})
    assert unknown_op["reason"] == "unknown_operation"
