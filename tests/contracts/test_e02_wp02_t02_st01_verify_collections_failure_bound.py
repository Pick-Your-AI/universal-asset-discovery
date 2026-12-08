"""Failure and boundary contract replay tests for UAD-E02-WP02-T02-ST01 (#268).

Replays every negative and boundary case (and verifies the two-tenant shared
public product case with zero shared device records) in
`tests/fixtures/planning/e02/collections.json` against the real three-collection
contract module (`docs/data-model/three-collection-architecture/three_collections.py`),
contract schema (`docs/data-model/three-collection-architecture/contract.json`),
and parent T02 contract test (`tests/contracts/test_e02_wp02_t02_collections.py`).

Verifies:
- Separate recording of fixture `input`/`preconditions`, `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`).
- Explicit identification of unsupported platforms or permissions
  (`live_postgresql_schemas_and_rls`, cross-schema FK DDL, catalog tenant/serial/raw
  leaks, shared device records, cross-tenant user-data links, compute without
  separate opt-in) — never a live pass.
- Two tenants referencing one public hardware product and one public software
  release with zero shared device records, preserved source payload lineage, and
  explicit unverified fields (`revision: null`, `revision_status: "unverified"`,
  `unverified_fields`).
- Passive discovery accepted without granting compute participation when
  `compute_participation_opt_in` is `False`.
- Migration SQL boundary checks (`MIG-001` accepted vs `MIG-002` rejected with
  `cross_schema_migration`).

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "collections.json"
CONTRACT_DIR = ROOT / "docs" / "data-model" / "three-collection-architecture"
THREE_COLLECTIONS_PATH = CONTRACT_DIR / "three_collections.py"
CONTRACT_JSON_PATH = CONTRACT_DIR / "contract.json"
PARENT_T01_TEST_PATH = CONTRACT_DIR / "test_three_collections.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp02_t02_collections.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0001_PATH = ROOT / "docs" / "adrs" / "0001-separate-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP02-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp02_t02_st01_parent_t01_three_collections"
T01_TEST_SYS_MODULE_KEY = "uad_e02_wp02_t02_st01_parent_t01_tests"
T02_SYS_MODULE_KEY = "uad_e02_wp02_t02_st01_parent_t02_collections"

LEGACY_T01_NEGATIVE_CASE_NAMES = (
    "negative-catalog-tenant-leak",
    "negative-catalog-serial-leak",
    "negative-shared-device-record",
)

BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "COL-002-CATALOG-TENANT-LEAK-REJECTED",
    "COL-003-CATALOG-SERIAL-LEAK-REJECTED",
    "COL-004-SHARED-DEVICE-RECORD-REJECTED",
    "COL-005-CROSS-TENANT-DEVICE-LINK-REJECTED",
    "COL-006-CATALOG-TO-CATALOG-REFERENCE-REJECTED",
    "COL-007-DANGLING-CATALOG-REFERENCE-REJECTED",
    "COL-008-MISSING-TENANT-ON-USER-DATA-REJECTED",
    "COL-009-UNDECLARED-SCHEMA-REJECTED",
    "COL-010-PASSIVE-DISCOVERY-COMPUTE-OPT-IN-BOUNDARY",
    "COL-011-CATALOG-RAW-PAYLOAD-LEAK-REJECTED",
)

ALL_BOUNDARY_CASE_IDS = (
    "COL-001-TWO-TENANTS-ONE-PUBLIC-PRODUCT",
    *BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS,
)

ALL_MIGRATION_CASE_IDS = (
    "MIG-001-OWN-SCHEMA-DDL-ACCEPTED",
    "MIG-002-CROSS-SCHEMA-FK-REJECTED",
)

NEGATIVE_AND_BOUNDARY_MIGRATION_IDS = ("MIG-002-CROSS-SCHEMA-FK-REJECTED",)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e02_wp02_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, THREE_COLLECTIONS_PATH)
PARENT_T01_TESTS = _load_module(T01_TEST_SYS_MODULE_KEY, PARENT_T01_TEST_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _boundary_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["boundary_cases"]}


def _migration_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["migration_boundary_cases"]}


def _legacy_cases_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["name"]: case for case in fixture["cases"]}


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


def _evaluate_compute_opt_in_gate(dataset: dict[str, Any], requested_operation: str) -> dict[str, Any]:
    """Evaluate passive discovery vs separate compute participation opt-in boundary."""
    devices = dataset.get("user_data", {}).get("device", [])
    all_opted_in = bool(devices) and all(
        bool(dev.get("compute_participation_opt_in")) for dev in devices
    )
    if requested_operation == "compute_participation_dispatch" and not all_opted_in:
        return {
            "compute_participation_allowed": False,
            "compute_gate_disposition": "refused_requires_separate_opt_in",
        }
    return {
        "compute_participation_allowed": all_opted_in,
        "compute_gate_disposition": "allowed" if all_opted_in else "passive_only",
    }


def _replay_boundary_case(
    fixture: dict[str, Any],
    contract: dict[str, Any],
    case_id: str,
) -> dict[str, Any]:
    """Replay one dataset boundary case against PARENT_T01 with separate input/expected/observed."""
    case = _boundary_cases_by_id(fixture)[case_id]
    dataset = case["input"]["dataset"]
    violations = PARENT_T01.validate_dataset(dataset, contract)
    violation_codes = sorted({v.code for v in violations})

    if case_id == "COL-001-TWO-TENANTS-ONE-PUBLIC-PRODUCT":
        hw_obs = dataset["user_data"]["hardware_observation"]
        sw_inst = dataset["user_data"]["software_installation"]
        distinct_hw_tenants = len({o["tenant_id"] for o in hw_obs})
        distinct_sw_tenants = len({s["tenant_id"] for s in sw_inst})
        device_tenants: dict[str, set[str]] = {}
        for dev in dataset["user_data"]["device"]:
            device_tenants.setdefault(dev["id"], set()).add(dev["tenant_id"])
        shared_devices = sorted(did for did, tenants in device_tenants.items() if len(tenants) > 1)
        lineage_fields = (
            "source_id",
            "source_record_id",
            "observed_at",
            "ingested_at",
            "collector_version",
            "schema_version",
            "raw_value",
            "normalized_value",
            "match_confidence",
        )
        lineage_preserved = all(all(obs.get(f) is not None for f in lineage_fields) for obs in hw_obs)
        unverified_explicit = (
            dataset["hardware_catalog"]["product_model"][0]["revision"] is None
            and dataset["hardware_catalog"]["product_model"][0]["revision_status"] == "unverified"
            and all(obs.get("unverified_fields") == ["revision"] for obs in hw_obs)
        )
        accepted = len(violation_codes) == 0
        replayed = {
            "disposition": "accepted" if accepted else "rejected",
            "accepted": accepted,
            "violation_codes": violation_codes,
            "distinct_tenants_referencing_product": (
                distinct_hw_tenants if distinct_hw_tenants == distinct_sw_tenants else 0
            ),
            "shared_device_ids": shared_devices,
            "source_lineage_preserved": lineage_preserved,
            "unverified_fields_explicit": unverified_explicit,
            "live_pass": False,
        }
    elif case_id == "COL-010-PASSIVE-DISCOVERY-COMPUTE-OPT-IN-BOUNDARY":
        dataset_accepted = len(violation_codes) == 0
        gate = _evaluate_compute_opt_in_gate(
            dataset, case["input"]["requested_operation"]
        )
        disposition = (
            "accepted_passive_only_compute_refused"
            if dataset_accepted and not gate["compute_participation_allowed"]
            else ("accepted" if dataset_accepted else "rejected")
        )
        replayed = {
            "disposition": disposition,
            "dataset_accepted": dataset_accepted,
            "violation_codes": violation_codes,
            "compute_participation_allowed": gate["compute_participation_allowed"],
            "compute_gate_disposition": gate["compute_gate_disposition"],
            "live_pass": False,
        }
    else:
        accepted = len(violation_codes) == 0
        replayed = {
            "disposition": "accepted" if accepted else "rejected",
            "accepted": accepted,
            "violation_codes": violation_codes,
            "live_pass": False,
        }

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "payload": copy.deepcopy(case["input"]),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


def _replay_migration_case(
    fixture: dict[str, Any],
    contract: dict[str, Any],
    case_id: str,
) -> dict[str, Any]:
    """Replay one migration SQL boundary case against PARENT_T01.validate_migration_sql."""
    case = _migration_cases_by_id(fixture)[case_id]
    inp = case["input"]
    violations = PARENT_T01.validate_migration_sql(inp["schema"], inp["sql"], contract)
    violation_codes = sorted({v.code for v in violations})
    accepted = len(violation_codes) == 0
    replayed = {
        "disposition": "accepted" if accepted else "rejected",
        "accepted": accepted,
        "violation_codes": violation_codes,
        "live_pass": False,
    }
    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "payload": copy.deepcopy(inp),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp02_t02_st01_")
    assert T01_TEST_SYS_MODULE_KEY.startswith("uad_e02_wp02_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp02_t02_st01_")
    assert len({T01_SYS_MODULE_KEY, T01_TEST_SYS_MODULE_KEY, T02_SYS_MODULE_KEY}) == 3

    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T01_TEST_SYS_MODULE_KEY] is PARENT_T01_TESTS
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02

    assert Path(PARENT_T01.__file__).resolve() == THREE_COLLECTIONS_PATH.resolve()
    assert Path(PARENT_T01_TESTS.__file__).resolve() == PARENT_T01_TEST_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("Violation", "load_contract", "validate_dataset", "validate_migration_sql", "run_fixture"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in ("ContractShape", "FixtureCases", "Mutations", "MigrationBoundary"):
        assert hasattr(PARENT_T01_TESTS, attr), f"missing T01 test class {attr}"
    for attr in ("tc", "_load_fixture", "_boundary_case", "_migration_case"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        CONTRACT_DIR,
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_offline_posture_and_unsupported_platforms() -> None:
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
    assert unsupported == {
        "live_postgresql_schemas_and_rls": "unsupported_offline_only_deferred_to_data_plane",
        "cross_schema_foreign_key_ddl": "refused_cross_schema_migration",
        "catalog_tenant_or_serial_embedding": "refused_catalog_forbidden_field",
        "shared_device_record_across_tenants": "refused_shared_device",
        "cross_tenant_user_data_link": "refused_cross_tenant_reference",
        "compute_participation_without_separate_opt_in": "refused_requires_separate_opt_in",
    }

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, pattern
    assert not re.search(
        r"(password|passwd|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )
    for text_val in _walk_strings(fixture):
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    adr_doc = ADR_0001_PATH.read_text(encoding="utf-8").lower()
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
        assert schema_name in adr_doc, schema_name
        assert schema_name in st01_prompt, schema_name


def test_fixture_separates_input_expected_failure_state_and_observed() -> None:
    fixture = _load_fixture()
    boundary_cases = _boundary_cases_by_id(fixture)
    migration_cases = _migration_cases_by_id(fixture)

    assert tuple(c["case_id"] for c in fixture["boundary_cases"]) == ALL_BOUNDARY_CASE_IDS
    assert tuple(c["case_id"] for c in fixture["migration_boundary_cases"]) == ALL_MIGRATION_CASE_IDS

    discovered_boundary_neg = tuple(
        c["case_id"]
        for c in fixture["boundary_cases"]
        if c["kind"] in {"negative", "boundary"}
    )
    assert discovered_boundary_neg == BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS

    discovered_migration_neg = tuple(
        c["case_id"]
        for c in fixture["migration_boundary_cases"]
        if c["kind"] in {"negative", "boundary"}
    )
    assert discovered_migration_neg == NEGATIVE_AND_BOUNDARY_MIGRATION_IDS

    for case in (*boundary_cases.values(), *migration_cases.values()):
        case_id = case["case_id"]
        assert isinstance(case["preconditions"], dict) and case["preconditions"], case_id
        assert isinstance(case["input"], dict) and case["input"], case_id
        assert isinstance(case["expected"], dict) and case["expected"], case_id
        assert isinstance(case["failure_state"], dict) and case["failure_state"], case_id
        assert isinstance(case["observed_outcome"], dict) and case["observed_outcome"], case_id
        assert case["expected"] is not case["observed_outcome"], case_id
        assert case["input"] is not case["expected"], case_id
        assert case["observed_outcome"]["live_pass"] is False, case_id
        assert case["observed_outcome"]["telemetry_present"] is False, case_id
        assert case["observed_outcome"]["credentials_present"] is False, case_id


# ------------------------------------------------------------------ legacy T01 & full boundary replay


@pytest.mark.parametrize("case_name", LEGACY_T01_NEGATIVE_CASE_NAMES)
def test_replay_legacy_t01_negative_case_against_real_contract(case_name: str) -> None:
    fixture = _load_fixture()
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)
    case = _legacy_cases_by_name(fixture)[case_name]

    assert case["expect"] == "reject"
    violations = PARENT_T01.validate_dataset(case["dataset"], contract)
    observed_codes = sorted({v.code for v in violations})
    assert observed_codes, case_name
    assert set(case["expect_codes"]) <= set(observed_codes), (case_name, observed_codes)
    assert PARENT_T01.run_fixture(FIXTURE_PATH, contract) == []


@pytest.mark.parametrize("case_id", BOUNDARY_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)
    record = _replay_boundary_case(fixture, contract, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["kind"] in {"negative", "boundary"}
    assert record["expected"] is not record["observed"]
    assert record["input"] is not record["expected"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    assert replayed["live_pass"] is False
    assert replayed["violation_codes"] == fixture_observed["violation_codes"]
    assert replayed["disposition"] == expected["disposition"] == fixture_observed["disposition"]

    if record["kind"] == "negative":
        assert expected["accepted"] is False
        assert replayed["accepted"] is False
        assert fixture_observed["accepted"] is False
        assert record["failure_state"]["rejected"] is True
        assert set(expected["expect_codes"]) <= set(replayed["violation_codes"])
        assert record["failure_state"]["reason"] in replayed["violation_codes"]
    else:
        assert expected["expect_codes"] == []
        assert replayed["violation_codes"] == []
        assert expected["dataset_accepted"] is True
        assert replayed["dataset_accepted"] is True
        assert replayed["compute_participation_allowed"] is False
        assert expected["compute_participation_allowed"] is False
        assert replayed["compute_gate_disposition"] == expected["compute_gate_disposition"]
        assert fixture_observed["compute_gate_disposition"] == expected["compute_gate_disposition"]
        assert record["failure_state"]["rejected"] is False
        assert record["failure_state"]["compute_rejected"] is True

    # Mutating a copy of observed must never alter expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["mutated"] = True
    assert record["expected"] == _boundary_cases_by_id(fixture)[case_id]["expected"]


@pytest.mark.parametrize("case_id", ALL_MIGRATION_CASE_IDS)
def test_replay_migration_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)
    record = _replay_migration_case(fixture, contract, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert replayed["live_pass"] is False
    assert fixture_observed["live_pass"] is False
    assert replayed["disposition"] == expected["disposition"] == fixture_observed["disposition"]
    assert replayed["accepted"] is expected["accepted"] is fixture_observed["accepted"]
    assert replayed["violation_codes"] == fixture_observed["violation_codes"]

    if record["kind"] == "negative":
        assert record["failure_state"]["rejected"] is True
        assert set(expected["expect_codes"]) <= set(replayed["violation_codes"])
        assert record["failure_state"]["reason"] == "cross_schema_migration"
    else:
        assert record["failure_state"]["rejected"] is False
        assert expected["expect_codes"] == []
        assert replayed["violation_codes"] == []


# ------------------------------------------------------------------ targeted domain assertions


def test_two_tenants_reference_one_public_product_without_shared_devices() -> None:
    fixture = _load_fixture()
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)

    legacy_pos = _legacy_cases_by_name(fixture)["two-tenants-one-public-product"]
    assert legacy_pos["expect"] == "accept"
    assert PARENT_T01.validate_dataset(legacy_pos["dataset"], contract) == []

    record = _replay_boundary_case(fixture, contract, "COL-001-TWO-TENANTS-ONE-PUBLIC-PRODUCT")
    assert record["live_pass"] is False
    assert record["failure_state"] == {"rejected": False, "reason": None}
    assert record["observed"]["replayed"] == {
        "disposition": "accepted",
        "accepted": True,
        "violation_codes": [],
        "distinct_tenants_referencing_product": 2,
        "shared_device_ids": [],
        "source_lineage_preserved": True,
        "unverified_fields_explicit": True,
        "live_pass": False,
    }
    assert record["expected"]["distinct_tenants_referencing_product"] == 2
    assert record["expected"]["shared_device_ids"] == []
    assert record["expected"]["source_lineage_preserved"] is True
    assert record["expected"]["unverified_fields_explicit"] is True

    # Confirm that mutating the two-tenant dataset to share a device ID immediately triggers shared_device.
    mutated = copy.deepcopy(record["input"]["payload"]["dataset"])
    mutated["user_data"]["device"][1]["id"] = mutated["user_data"]["device"][0]["id"]
    mutated_codes = {v.code for v in PARENT_T01.validate_dataset(mutated, contract)}
    assert {"shared_device", "duplicate_id"} <= mutated_codes


def test_catalog_isolation_rejects_tenant_serial_and_raw_payload_fields() -> None:
    fixture = _load_fixture()
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)

    for case_id in (
        "COL-002-CATALOG-TENANT-LEAK-REJECTED",
        "COL-003-CATALOG-SERIAL-LEAK-REJECTED",
        "COL-011-CATALOG-RAW-PAYLOAD-LEAK-REJECTED",
    ):
        record = _replay_boundary_case(fixture, contract, case_id)
        assert record["observed"]["replayed"]["violation_codes"] == ["catalog_forbidden_field"]
        assert record["failure_state"]["reason"] == "catalog_forbidden_field"
        assert record["live_pass"] is False

    # Dynamic nested probes against hardware_catalog and software_catalog.
    nested_serial_probe = {
        "hardware_catalog": {
            "product_model": [
                {
                    "id": "57e17c40-5164-42d5-8ba5-9c1d0b9a39f3",
                    "identifiers": {"nested": {"unit_serial_hint": "SYNTHETIC-PLACEHOLDER"}},
                }
            ]
        }
    }
    assert [v.code for v in PARENT_T01.validate_dataset(nested_serial_probe, contract)] == [
        "catalog_forbidden_field"
    ]

    for forbidden_key in contract["catalog_forbidden_fields"]:
        probe = {
            "software_catalog": {
                "release": [
                    {
                        "id": "165797f5-43bf-4aa6-ade6-6fe89ed50d8b",
                        forbidden_key: "synthetic-placeholder-value",
                    }
                ]
            }
        }
        codes = {v.code for v in PARENT_T01.validate_dataset(probe, contract)}
        assert "catalog_forbidden_field" in codes, forbidden_key


def test_tenant_reference_schema_and_migration_boundaries() -> None:
    fixture = _load_fixture()
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)

    # COL-004 shared device produces both duplicate_id and shared_device in observed_outcome,
    # while expected.expect_codes asserts shared_device.
    col004 = _replay_boundary_case(fixture, contract, "COL-004-SHARED-DEVICE-RECORD-REJECTED")
    assert col004["expected"]["expect_codes"] == ["shared_device"]
    assert col004["observed"]["replayed"]["violation_codes"] == ["duplicate_id", "shared_device"]
    assert col004["observed"]["fixture_observed"]["violation_codes"] == [
        "duplicate_id",
        "shared_device",
    ]
    assert col004["failure_state"] == {"rejected": True, "reason": "shared_device"}

    expected_single_codes = {
        "COL-005-CROSS-TENANT-DEVICE-LINK-REJECTED": "cross_tenant_reference",
        "COL-006-CATALOG-TO-CATALOG-REFERENCE-REJECTED": "reference_direction",
        "COL-007-DANGLING-CATALOG-REFERENCE-REJECTED": "dangling_reference",
        "COL-008-MISSING-TENANT-ON-USER-DATA-REJECTED": "missing_tenant",
        "COL-009-UNDECLARED-SCHEMA-REJECTED": "unknown_schema",
    }
    for case_id, code in expected_single_codes.items():
        record = _replay_boundary_case(fixture, contract, case_id)
        assert record["observed"]["replayed"]["violation_codes"] == [code], case_id
        assert record["expected"]["expect_codes"] == [code], case_id
        assert record["failure_state"] == {"rejected": True, "reason": code}, case_id

    # Cross-schema migration DDL in any direction must be refused.
    for schema, sql in (
        (
            "user_data",
            "ALTER TABLE user_data.software_installation ADD FOREIGN KEY (software_catalog_id) "
            "REFERENCES software_catalog.release (id);",
        ),
        (
            "hardware_catalog",
            "CREATE VIEW hardware_catalog.leak AS SELECT * FROM USER_DATA.device;",
        ),
    ):
        found = PARENT_T01.validate_migration_sql(schema, sql, contract)
        assert [v.code for v in found] == ["cross_schema_migration"]


def test_passive_discovery_compute_opt_in_gate_refusal_and_explicit_opt_in_boundary() -> None:
    fixture = _load_fixture()
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)

    col010 = _replay_boundary_case(
        fixture, contract, "COL-010-PASSIVE-DISCOVERY-COMPUTE-OPT-IN-BOUNDARY"
    )
    assert col010["observed"]["replayed"] == {
        "disposition": "accepted_passive_only_compute_refused",
        "dataset_accepted": True,
        "violation_codes": [],
        "compute_participation_allowed": False,
        "compute_gate_disposition": "refused_requires_separate_opt_in",
        "live_pass": False,
    }
    assert col010["failure_state"] == {
        "rejected": False,
        "compute_rejected": True,
        "reason": "separate_compute_opt_in_required",
    }

    # Explicit synthetic opt-in probe on a copy must allow compute only when granted.
    opted_in_dataset = copy.deepcopy(col010["input"]["payload"]["dataset"])
    opted_in_dataset["user_data"]["device"][0]["compute_participation_opt_in"] = True
    assert PARENT_T01.validate_dataset(opted_in_dataset, contract) == []
    assert _evaluate_compute_opt_in_gate(
        opted_in_dataset, "compute_participation_dispatch"
    ) == {
        "compute_participation_allowed": True,
        "compute_gate_disposition": "allowed",
    }


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    contract = PARENT_T01.load_contract(CONTRACT_JSON_PATH)
    snapshot = copy.deepcopy(fixture)

    first_b = [_replay_boundary_case(fixture, contract, cid) for cid in ALL_BOUNDARY_CASE_IDS]
    second_b = [_replay_boundary_case(fixture, contract, cid) for cid in ALL_BOUNDARY_CASE_IDS]
    assert first_b == second_b

    first_m = [_replay_migration_case(fixture, contract, cid) for cid in ALL_MIGRATION_CASE_IDS]
    second_m = [_replay_migration_case(fixture, contract, cid) for cid in ALL_MIGRATION_CASE_IDS]
    assert first_m == second_m

    assert fixture == snapshot


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
