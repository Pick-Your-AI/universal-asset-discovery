"""Offline contract tests for UAD-E02-WP02-T02 (#236) and UAD-E02-WP02-T02-ST01 (#268).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/collections.json` against the three-collection
architecture contract (`docs/data-model/three-collection-architecture/contract.json`
and `docs/data-model/three-collection-architecture/three_collections.py`):
- Preserved T01 cases (`two-tenants-one-public-product`,
  `negative-catalog-tenant-leak`, `negative-catalog-serial-leak`,
  `negative-shared-device-record`)
- Two tenants referencing one public product in `hardware_catalog` and one
  public release in `software_catalog` with zero shared device records
- Strict schema isolation across `user_data`, `hardware_catalog`, and
  `software_catalog` (catalogs never embed tenant, device, serial, or raw
  payload fields; `user_data` owns unit-specific records and source lineage)
- Explicit unverified fields (`revision: null`, `revision_status: "unverified"`,
  `unverified_fields`) and passive-discovery vs separate compute opt-in gate
- Negative boundary rejections (`cross_tenant_reference`, `reference_direction`,
  `dangling_reference`, `missing_tenant`, `unknown_schema`, `shared_device`,
  `catalog_forbidden_field`) and cross-schema migration SQL boundary checks
- Separate recording of preconditions, inputs, expected outcomes, failure
  states, and observed outcomes with `live_pass=False` and zero real
  telemetry or credentials

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "collections.json"
CONTRACT_DIR = ROOT / "docs" / "data-model" / "three-collection-architecture"
THREE_COLLECTIONS_PATH = CONTRACT_DIR / "three_collections.py"
CONTRACT_JSON_PATH = CONTRACT_DIR / "contract.json"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "collections.md"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)


def _load_three_collections_module() -> Any:
    """Load the T01 three_collections module with sys.modules registered pre-exec."""
    mod_name = "e02_wp02_t01_three_collections"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, THREE_COLLECTIONS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


tc = _load_three_collections_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _migration_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["migration_boundary_cases"] if c["case_id"] == case_id)


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for val in node.values():
            strings.extend(_walk_strings(val))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert CONTRACT_JSON_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        CONTRACT_DIR,
        ROOT / "docs" / "planning" / "e02",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.three-collections"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["work_item"] == "UAD-E02-WP02-T02"
    assert fixture["issue"] == 236
    assert fixture["parent"] == {"id": "UAD-E02-WP02", "issue": 77}
    assert fixture["subtask"] == {"id": "UAD-E02-WP02-T02-ST01", "issue": 268}
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_real_pii_or_serials"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["cross_schema_foreign_keys"] is False
    assert boundaries["catalog_to_catalog_references_allowed"] is False
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_postgresql_schemas_and_rls"] == (
        "unsupported_offline_only_deferred_to_data_plane"
    )
    assert unsupported["cross_schema_foreign_key_ddl"] == "refused_cross_schema_migration"
    assert unsupported["catalog_tenant_or_serial_embedding"] == "refused_catalog_forbidden_field"
    assert unsupported["shared_device_record_across_tenants"] == "refused_shared_device"
    assert unsupported["cross_tenant_user_data_link"] == "refused_cross_tenant_reference"
    assert unsupported["compute_participation_without_separate_opt_in"] == (
        "refused_requires_separate_opt_in"
    )

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text
    for text in _walk_strings(fixture):
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text


# ------------------------------------------------------------------ preserved T01 contract & cases


def test_preserved_t01_cases_and_contract_alignment() -> None:
    fixture = _load_fixture()
    contract = tc.load_contract(CONTRACT_JSON_PATH)

    assert set(contract["schemas"]) == {"user_data", "hardware_catalog", "software_catalog"}
    assert contract["cross_schema_foreign_keys"] is False
    assert {ref["from"] for ref in contract["references"]} == {"user_data"}

    assert tc.run_fixture(FIXTURE_PATH, contract) == []

    by_name = {case["name"]: case for case in fixture["cases"]}
    assert set(by_name) >= {
        "two-tenants-one-public-product",
        "negative-catalog-tenant-leak",
        "negative-catalog-serial-leak",
        "negative-shared-device-record",
    }
    assert by_name["two-tenants-one-public-product"]["expect"] == "accept"
    assert by_name["negative-catalog-tenant-leak"]["expect_codes"] == ["catalog_forbidden_field"]
    assert by_name["negative-catalog-serial-leak"]["expect_codes"] == ["catalog_forbidden_field"]
    assert by_name["negative-shared-device-record"]["expect_codes"] == ["shared_device"]


# ------------------------------------------------------------------ boundary cases & ST01 separation


def test_all_boundary_cases_record_separate_outcomes_and_match_validator() -> None:
    fixture = _load_fixture()
    contract = tc.load_contract(CONTRACT_JSON_PATH)
    cases = fixture["boundary_cases"]
    assert len(cases) >= 11

    seen_ids: set[str] = set()
    for case in cases:
        case_id = case["case_id"]
        assert case_id not in seen_ids
        seen_ids.add(case_id)

        assert case["kind"] in {"positive", "negative", "boundary"}
        assert case["preconditions"]["offline_replay_only"] is True
        assert case["preconditions"]["live_operations_allowed"] is False

        observed = case["observed_outcome"]
        assert observed["live_pass"] is False
        assert observed["telemetry_present"] is False
        assert observed["credentials_present"] is False

        violations = tc.validate_dataset(case["input"]["dataset"], contract)
        actual_codes = sorted({v.code for v in violations})
        assert observed["violation_codes"] == actual_codes, case_id

        expected = case["expected"]
        if case["kind"] == "negative":
            assert expected["accepted"] is False
            assert case["failure_state"]["rejected"] is True
            assert set(expected["expect_codes"]) <= set(actual_codes), case_id
        else:
            assert expected["expect_codes"] == []
            assert actual_codes == [], case_id
            assert case["failure_state"]["rejected"] is False


def test_two_tenants_one_public_product_without_shared_devices_and_with_lineage() -> None:
    fixture = _load_fixture()
    contract = tc.load_contract(CONTRACT_JSON_PATH)
    case = _boundary_case(fixture, "COL-001-TWO-TENANTS-ONE-PUBLIC-PRODUCT")
    dataset = case["input"]["dataset"]

    assert tc.validate_dataset(dataset, contract) == []

    hw_models = dataset["hardware_catalog"]["product_model"]
    sw_releases = dataset["software_catalog"]["release"]
    assert len(hw_models) == 1
    assert len(sw_releases) == 1
    assert hw_models[0]["revision"] is None
    assert hw_models[0]["revision_status"] == "unverified"

    devices = dataset["user_data"]["device"]
    devices_by_tenant: dict[str, set[str]] = {}
    for device in devices:
        assert device["passive_discovery_opt_in"] is True
        assert device["compute_participation_opt_in"] is False
        devices_by_tenant.setdefault(device["tenant_id"], set()).add(device["id"])
    assert len(devices_by_tenant) == 2
    tenant_a_devices, tenant_b_devices = devices_by_tenant.values()
    assert not (tenant_a_devices & tenant_b_devices)

    hw_obs = dataset["user_data"]["hardware_observation"]
    assert len({o["tenant_id"] for o in hw_obs}) == 2
    assert {o["hardware_catalog_id"] for o in hw_obs} == {hw_models[0]["id"]}
    for obs in hw_obs:
        assert obs["source_id"].startswith("synthetic-example-")
        assert obs["source_record_id"]
        assert obs["observed_at"]
        assert obs["ingested_at"]
        assert obs["collector_version"]
        assert obs["schema_version"]
        assert isinstance(obs["raw_value"], dict)
        assert isinstance(obs["normalized_value"], dict)
        assert obs["unverified_fields"] == ["revision"]

    sw_installs = dataset["user_data"]["software_installation"]
    assert len({s["tenant_id"] for s in sw_installs}) == 2
    assert {s["software_catalog_id"] for s in sw_installs} == {sw_releases[0]["id"]}


def test_negative_catalog_isolation_and_tenant_boundary_cases() -> None:
    fixture = _load_fixture()
    contract = tc.load_contract(CONTRACT_JSON_PATH)

    expected_by_case = {
        "COL-002-CATALOG-TENANT-LEAK-REJECTED": "catalog_forbidden_field",
        "COL-003-CATALOG-SERIAL-LEAK-REJECTED": "catalog_forbidden_field",
        "COL-004-SHARED-DEVICE-RECORD-REJECTED": "shared_device",
        "COL-005-CROSS-TENANT-DEVICE-LINK-REJECTED": "cross_tenant_reference",
        "COL-006-CATALOG-TO-CATALOG-REFERENCE-REJECTED": "reference_direction",
        "COL-007-DANGLING-CATALOG-REFERENCE-REJECTED": "dangling_reference",
        "COL-008-MISSING-TENANT-ON-USER-DATA-REJECTED": "missing_tenant",
        "COL-009-UNDECLARED-SCHEMA-REJECTED": "unknown_schema",
        "COL-011-CATALOG-RAW-PAYLOAD-LEAK-REJECTED": "catalog_forbidden_field",
    }

    for case_id, expected_code in expected_by_case.items():
        case = _boundary_case(fixture, case_id)
        codes = {v.code for v in tc.validate_dataset(case["input"]["dataset"], contract)}
        assert expected_code in codes, case_id
        assert case["failure_state"]["reason"] == expected_code


def test_passive_discovery_requires_separate_compute_opt_in() -> None:
    fixture = _load_fixture()
    contract = tc.load_contract(CONTRACT_JSON_PATH)
    case = _boundary_case(fixture, "COL-010-PASSIVE-DISCOVERY-COMPUTE-OPT-IN-BOUNDARY")

    assert tc.validate_dataset(case["input"]["dataset"], contract) == []
    device = case["input"]["dataset"]["user_data"]["device"][0]
    assert device["passive_discovery_opt_in"] is True
    assert device["compute_participation_opt_in"] is False
    assert case["expected"]["dataset_accepted"] is True
    assert case["expected"]["compute_participation_allowed"] is False
    assert case["expected"]["compute_gate_disposition"] == "refused_requires_separate_opt_in"
    assert case["failure_state"]["compute_rejected"] is True
    assert case["failure_state"]["reason"] == "separate_compute_opt_in_required"
    assert case["observed_outcome"]["compute_participation_allowed"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_migration_boundary_cases_match_validate_migration_sql() -> None:
    fixture = _load_fixture()
    contract = tc.load_contract(CONTRACT_JSON_PATH)

    own = _migration_case(fixture, "MIG-001-OWN-SCHEMA-DDL-ACCEPTED")
    own_violations = tc.validate_migration_sql(own["input"]["schema"], own["input"]["sql"], contract)
    assert own_violations == []
    assert own["observed_outcome"]["violation_codes"] == []
    assert own["observed_outcome"]["live_pass"] is False

    cross = _migration_case(fixture, "MIG-002-CROSS-SCHEMA-FK-REJECTED")
    cross_violations = tc.validate_migration_sql(
        cross["input"]["schema"], cross["input"]["sql"], contract
    )
    cross_codes = sorted({v.code for v in cross_violations})
    assert cross_codes == ["cross_schema_migration"]
    assert cross["observed_outcome"]["violation_codes"] == cross_codes
    assert cross["failure_state"]["reason"] == "cross_schema_migration"
    assert cross["observed_outcome"]["live_pass"] is False
