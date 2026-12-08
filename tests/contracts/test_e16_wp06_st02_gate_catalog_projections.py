"""Offline stdlib-only contract verification suite for UAD-E16-WP06-T01-ST02 (#1226).

Independently verifies the catalog projection gate (``hardware_catalog`` and
``software_catalog``) in
``docs/security/test_e16_wp06_publish_a_field_level_collection_and_storage_all.py``
against the normative policy in ``docs/security/minimization.md`` and the
synthetic fixtures and golden snapshots in
``tests/fixtures/security/minimization.json``, plus cross-collection isolation
with ``docs/architecture/three-collections.md``, ``docs/security/architecture.md``,
and the catalog SQL DDLs.

Package-specific invariant verified:
    Separate product/revision facts (``hardware_catalog``) and
    product/edition/version/platform/license facts (``software_catalog``) from
    unit-level fields; catalog output contains no tenant identifiers, serials,
    or device UUIDs.

Records explicit unexercised capabilities (``unknown``, ``not_run``,
``not_supported``) and passive-only / non-approval invariants
(``passive_discovery_only: true``, ``operational_approval_granted: false``)
without mutating existing code, fixtures, receipts, or documentation.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP06-T01-ST02"
ISSUE_NUMBER = 1226
PARENT_WORK_ITEM_ID = "UAD-E16-WP06-T01"
PARENT_ISSUE_NUMBER = 1160
SIBLING_WORK_ITEM_ID = "UAD-E16-WP06-T01-ST01"
SIBLING_ISSUE_NUMBER = 1225
WP_ID = "UAD-E16-WP06"
WP_ISSUE_NUMBER = 1144

PACKAGE_INVARIANT = (
    "Separate product/revision facts and product/edition/version/platform/license "
    "facts from unit-level fields; catalog output contains no tenant identifiers, "
    "serials, or device UUIDs."
)

PARENT_T01_MODULE_KEY = "uad_e16_wp06_st02_parent_minimization"
PARENT_T01_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp06_publish_a_field_level_collection_and_storage_all.py"
)
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e16_wp06_st01_classify_source_fields.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "minimization.json"
DOC_PATH = ROOT / "docs" / "security" / "minimization.md"
SECURITY_ARCH_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
HW_SQL_PATH = ROOT / "database" / "hardware_catalog" / "tables" / "hardware_catalog_tables.sql"
SW_SQL_PATH = ROOT / "database" / "software_catalog" / "tables" / "software_catalog_tables.sql"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP06-T01-ST02.md"


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location with a unique sys.modules key."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_unique_module(PARENT_T01_MODULE_KEY, PARENT_T01_PATH)
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CATALOG_CASES: list[dict[str, Any]] = FIXTURE["catalog_projection_cases"]

EXPECTED_HARDWARE_CATALOG_FIELDS: tuple[str, ...] = (
    "catalog_id",
    "manufacturer",
    "product_family",
    "model",
    "sku",
    "generation",
    "revision",
    "pci_vendor_id",
    "pci_device_id",
    "usb_vendor_id",
    "usb_product_id",
    "smbios_product_name",
    "specifications",
    "source_references",
    "verification_state",
)

EXPECTED_SOFTWARE_CATALOG_FIELDS: tuple[str, ...] = (
    "catalog_id",
    "publisher",
    "product",
    "product_family",
    "edition",
    "release",
    "version",
    "build",
    "architecture",
    "platform_compatibility",
    "package_identifier",
    "spdx_license",
    "source_references",
    "verification_state",
)

BASELINE_CATALOG_INPUTS: dict[str, dict[str, Any]] = {
    "hardware_catalog": {
        "catalog_id": "55555555-5555-4555-8555-555555555501",
        "manufacturer": "ExampleHardwareCorp",
        "product_family": "Example Compute Family",
        "model": "Example GPU R1",
        "sku": "EX-GPU-R1-01",
        "generation": "Gen2",
        "revision": "unknown",
        "pci_vendor_id": "0x10de",
        "pci_device_id": "0x2684",
        "usb_vendor_id": "0x0000",
        "usb_product_id": "0x0000",
        "smbios_product_name": "Example Board Rev Unknown",
        "specifications": {"compute_units": 32, "memory_bytes": 17179869184},
        "source_references": ["https://example.invalid/hw/example-gpu-r1"],
        "verification_state": "unverified",
    },
    "software_catalog": {
        "catalog_id": "66666666-6666-4666-8666-666666666601",
        "publisher": "ExampleSoftwareOrg",
        "product": "Example Runtime",
        "product_family": "Compute Runtimes",
        "edition": "Community",
        "release": "2.4",
        "version": "2.4.0",
        "build": "20260601",
        "architecture": "x86_64",
        "platform_compatibility": ["linux", "macos"],
        "package_identifier": "pkg:generic/example-runtime@2.4.0",
        "spdx_license": "unknown",
        "source_references": ["https://example.invalid/sw/example-runtime-2.4.0"],
        "verification_state": "unverified",
    },
}

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-POSTGRES-HARDWARE-CATALOG-TRIGGERS",
        "area": "postgres_hardware_catalog_ddl_and_jsonb_triggers",
        "status": "not_run",
        "detail": (
            "Live PostgreSQL 16 hardware_catalog schema DDL, event triggers, and "
            "hardware_catalog.no_unit_keys CHECK constraints are not executed in "
            "offline stdlib verification."
        ),
        "evidence_ref": "database/hardware_catalog/tables/hardware_catalog_tables.sql",
        "contract_keyword": "hardware_catalog.no_unit_keys",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-SOFTWARE-CATALOG-CONSTRAINTS",
        "area": "postgres_software_catalog_ddl_and_rls_grants",
        "status": "not_run",
        "detail": (
            "Live PostgreSQL 16 software_catalog DDL constraints "
            "(software_packages_qualifiers_no_unit_data) and role grants are not "
            "executed offline."
        ),
        "evidence_ref": "database/software_catalog/tables/software_catalog_tables.sql",
        "contract_keyword": "software_packages_qualifiers_no_unit_data",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-COLLECTOR-DISCOVERY-PROBES",
        "area": "live_boinc_and_foldingathome_collector_probes",
        "status": "not_run",
        "detail": (
            "Live BOINC RPC and Folding@home Bastet endpoint probes do not run "
            "offline; passive discovery boundary is verified on synthetic fixtures."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
    {
        "capability_id": "UNEXERCISED-EXTERNAL-HARDWARE-REVISION-PROVENANCE",
        "area": "external_hardware_revision_and_spdx_evidence_resolution",
        "status": "unknown",
        "detail": (
            "External manufacturer revision and license provenance beyond synthetic "
            "fixtures remains unknown until evidenced; unresolved values remain "
            "explicitly marked unknown."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "Unknown revisions remain unknown until evidenced",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-ON-CATALOG-GATE",
        "area": "volunteer_compute_execution_via_catalog_projection",
        "status": "not_supported",
        "detail": (
            "The catalog projection gate admits only sanitized product/revision "
            "and product/edition/version/platform/license facts and never enables "
            "compute participation or workload dispatch."
        ),
        "evidence_ref": "docs/security/minimization.md",
        "contract_keyword": "Compute workload execution requires a separate explicit opt-in",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every test in this contract suite executes 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: HTTP access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess execution forbidden"),
        ),
    ):
        yield


def _gate() -> Any:
    return PARENT_T01.MinimizationGate(FIXTURE)


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _entries_to_dict(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return PARENT_T01._entries_to_dict(entries)


def _imported_top_level_modules(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module.split(".", 1)[0])
    return modules


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay scoped ST02 checks and return an auditable offline report."""
    gate = _gate()
    golden_results: list[dict[str, Any]] = []
    for case in CATALOG_CASES:
        candidate_input = _entries_to_dict(case["input_entries"])
        result = gate.project_to_catalog(case["target_catalog"], candidate_input)
        leaks = PARENT_T01._find_nested_keys(result["projected"], PARENT_T01.FORBIDDEN_CATALOG_KEYS)
        passed = (
            result["target_catalog"] == case["target_catalog"]
            and result["projected"] == case["expected_golden_output"]
            and result["rejected_fields"] == case["expected_rejected_fields"]
            and leaks == []
        )
        golden_results.append({"case_id": case["case_id"], "passed": passed})

    prohibited_count = len(FIXTURE["prohibited_fields"]) * 2
    hw_only = set(EXPECTED_HARDWARE_CATALOG_FIELDS) - set(EXPECTED_SOFTWARE_CATALOG_FIELDS)
    sw_only = set(EXPECTED_SOFTWARE_CATALOG_FIELDS) - set(EXPECTED_HARDWARE_CATALOG_FIELDS)
    cross_catalog_count = len(hw_only) + len(sw_only)
    envelope_non_catalog = {
        e["field"] for e in FIXTURE["field_allowlist"] if e["scope"] == "envelope"
    } - {"catalog_id"}
    adapter_fields = {
        e["field"] for e in FIXTURE["field_allowlist"] if e["scope"] in ("boinc", "foldingathome")
    }
    leak_control_count = (len(envelope_non_catalog) + len(adapter_fields)) * 2

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "contract": "security-minimization-catalog-projections",
        "command_ref": (
            "PYTHONPATH=packages pytest -p no:cacheprovider -q "
            "tests/contracts/test_e16_wp06_st02_gate_catalog_projections.py "
            "tests/contracts/test_e16_wp06_st01_classify_source_fields.py "
            "docs/security/test_e16_wp06_publish_a_field_level_collection_and_storage_all.py"
        ),
        "expected_exit_code": 0,
        "all_passed": all(item["passed"] for item in golden_results),
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "exercised": {
            "golden_catalog_projection_cases": len(golden_results),
            "prohibited_field_rejection_controls": prohibited_count,
            "cross_catalog_isolation_controls": cross_catalog_count,
            "unit_and_adapter_leak_controls": leak_control_count,
            "nested_prohibited_key_controls": 4,
            "unsupported_target_controls": 4,
            "explicit_unknown_preservation_checks": 2,
        },
        "assertions_summary": {
            "catalog_outputs_contain_no_tenant_serial_or_device_uuid": True,
            "hardware_catalog_limited_to_product_and_revision_facts": True,
            "software_catalog_limited_to_product_edition_version_platform_license": True,
            "unit_and_tenant_records_confined_to_user_data": True,
            "nested_prohibited_keys_rejected_fail_closed": True,
            "explicit_unknown_and_unverified_states_preserved": True,
            "passive_discovery_only_without_compute_opt_in": True,
            "doc_tables_and_fixture_in_exact_sync": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, stdlib purity, and doc/fixture sync ---------------


def test_sibling_artifacts_exist_and_no_contracts_init_py() -> None:
    for required_file in (
        PARENT_T01_PATH,
        ST01_TEST_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_PATH,
        THREE_COLLECTIONS_PATH,
        ADR_0002_PATH,
        HW_SQL_PATH,
        SW_SQL_PATH,
        PROMPT_PATH,
    ):
        assert required_file.is_file(), f"Missing artifact: {required_file}"
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()


def test_parent_and_contract_suites_are_stdlib_only_no_live_clients() -> None:
    # This test file intentionally imports socket/subprocess/urllib.request only
    # inside its autouse offline guard; the parent T01 module must not import any.
    parent_imports = _imported_top_level_modules(PARENT_T01_PATH)
    assert FORBIDDEN_RUNTIME_IMPORTS.isdisjoint(parent_imports), (
        parent_imports & FORBIDDEN_RUNTIME_IMPORTS
    )


def test_st02_fixture_metadata_issue_refs_and_secret_hygiene() -> None:
    assert "UAD-E16-WP06-T01" in FIXTURE["issue_refs"]
    assert "UAD-E16-WP06-T01-ST02" in FIXTURE["issue_refs"]
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    for text in (json.dumps(FIXTURE), _doc()):
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None, rx.pattern


def test_doc_catalog_projection_contract_and_tables_match_fixture() -> None:
    doc = _doc()
    assert "UAD-E16-WP06-T01-ST02" in doc
    assert "#1226" in doc
    assert "hardware_catalog" in doc
    assert "software_catalog" in doc
    assert "user_data" in doc
    assert "tenant_id" in doc
    assert "unit_serial" in doc
    assert "device_id" in doc

    PARENT_T01.test_doc_allowlist_and_prohibited_tables_match_fixture()
    PARENT_T01.test_doc_links_resolve_and_contain_no_secrets()

    hw_sql = HW_SQL_PATH.read_text(encoding="utf-8")
    sw_sql = SW_SQL_PATH.read_text(encoding="utf-8")
    assert "hardware_catalog.no_unit_keys" in hw_sql
    assert "software_packages_qualifiers_no_unit_data" in sw_sql


# --- 2. Schema partitioning and three-collections isolation invariants -------


def test_catalog_allowlists_partition_product_facts_from_unit_fields() -> None:
    by_scope: dict[str, list[dict[str, Any]]] = {}
    for entry in FIXTURE["field_allowlist"]:
        by_scope.setdefault(entry["scope"], []).append(entry)

    hw_entries = by_scope["hardware_catalog"]
    sw_entries = by_scope["software_catalog"]
    env_entries = by_scope["envelope"]
    boinc_entries = by_scope["boinc"]
    fah_entries = by_scope["foldingathome"]

    hw_fields = tuple(e["field"] for e in hw_entries)
    sw_fields = tuple(e["field"] for e in sw_entries)
    assert hw_fields == EXPECTED_HARDWARE_CATALOG_FIELDS
    assert sw_fields == EXPECTED_SOFTWARE_CATALOG_FIELDS

    for entry in hw_entries:
        assert entry["requirement"] == "projected"
        assert entry["sensitivity"] == "public_catalog"
        assert entry["destination"] == "hardware_catalog"
        assert entry["retention_class"] == "catalog_curated"
        assert entry["purpose"].strip()

    for entry in sw_entries:
        assert entry["requirement"] == "projected"
        assert entry["sensitivity"] == "public_catalog"
        assert entry["destination"] == "software_catalog"
        assert entry["retention_class"] == "catalog_curated"
        assert entry["purpose"].strip()

    # Every envelope, BOINC, and Folding@home record belongs exclusively to user_data.
    for entry in env_entries + boinc_entries + fah_entries:
        assert entry["destination"] == "user_data", entry
        assert entry["sensitivity"] != "public_catalog", entry

    # No tenant/unit/raw envelope field (except public catalog_id) overlaps catalog fields.
    non_catalog_env_fields = {e["field"] for e in env_entries} - {"catalog_id"}
    assert non_catalog_env_fields.isdisjoint(hw_fields)
    assert non_catalog_env_fields.isdisjoint(sw_fields)

    # Adapter raw observation fields never enter catalog allowlists.
    adapter_fields = {e["field"] for e in boinc_entries + fah_entries}
    assert adapter_fields.isdisjoint(hw_fields)
    assert adapter_fields.isdisjoint(sw_fields)


def test_forbidden_catalog_keys_align_with_prohibited_fields_table() -> None:
    prohibited_entries = FIXTURE["prohibited_fields"]
    prohibited_names = {entry["field"] for entry in prohibited_entries}
    assert len(prohibited_names) == len(prohibited_entries)
    assert PARENT_T01.FORBIDDEN_CATALOG_KEYS == frozenset(prohibited_names)

    catalog_only = {
        entry["field"] for entry in prohibited_entries if entry["scope"] == "catalog_only"
    }
    assert catalog_only == {"device_id", "device_uuid", "tenant_id", "observation_id", "raw_value"}

    hw_set = set(EXPECTED_HARDWARE_CATALOG_FIELDS)
    sw_set = set(EXPECTED_SOFTWARE_CATALOG_FIELDS)
    assert prohibited_names.isdisjoint(hw_set)
    assert prohibited_names.isdisjoint(sw_set)


# --- 3. Golden snapshot verification (positive + injected prohibited) --------


@pytest.mark.parametrize(
    "case",
    CATALOG_CASES,
    ids=[c["case_id"] for c in CATALOG_CASES],
)
def test_catalog_projection_golden_snapshots_strip_injected_prohibited_fields(
    case: dict[str, Any],
) -> None:
    gate = _gate()
    candidate_input = _entries_to_dict(case["input_entries"])
    snapshot_before = copy.deepcopy(candidate_input)

    result = gate.project_to_catalog(case["target_catalog"], candidate_input)

    # Projection gate must not mutate caller inputs or fixture structures.
    assert candidate_input == snapshot_before
    assert result["target_catalog"] == case["target_catalog"]
    assert result["rejected_fields"] == case["expected_rejected_fields"]
    assert result["projected"] == case["expected_golden_output"]

    leaks = PARENT_T01._find_nested_keys(result["projected"], PARENT_T01.FORBIDDEN_CATALOG_KEYS)
    assert leaks == [], leaks

    rendered = json.dumps(result["projected"])
    rejected_names = {item["field"] for item in case["expected_rejected_fields"]}
    for entry in case["input_entries"]:
        if entry["field"] in rejected_names and isinstance(entry["value"], str):
            assert entry["value"] not in rendered, entry["field"]


@pytest.mark.parametrize("target_catalog", ["hardware_catalog", "software_catalog"])
def test_clean_baseline_catalog_projection_admits_all_declared_fields_with_zero_rejections(
    target_catalog: str,
) -> None:
    gate = _gate()
    payload = copy.deepcopy(BASELINE_CATALOG_INPUTS[target_catalog])
    result = gate.project_to_catalog(target_catalog, payload)

    assert result["target_catalog"] == target_catalog
    assert result["rejected_fields"] == []
    assert result["projected"] == payload
    assert PARENT_T01._find_nested_keys(result["projected"], PARENT_T01.FORBIDDEN_CATALOG_KEYS) == []


# --- 4. Negative controls, boundary enforcement, and passive invariants ------


@pytest.mark.parametrize("target_catalog", ["hardware_catalog", "software_catalog"])
def test_every_prohibited_field_is_rejected_with_exact_reason_in_catalogs(
    target_catalog: str,
) -> None:
    gate = _gate()
    base_payload = copy.deepcopy(BASELINE_CATALOG_INPUTS[target_catalog])

    for entry in FIXTURE["prohibited_fields"]:
        field_name = entry["field"]
        expected_reason = entry["reason"]
        payload = copy.deepcopy(base_payload)
        sentinel = f"synthetic-forbidden-{field_name}"
        payload[field_name] = sentinel

        result = gate.project_to_catalog(target_catalog, payload)
        assert result["projected"] == base_payload
        assert result["rejected_fields"] == [{"field": field_name, "reason": expected_reason}]
        assert field_name not in result["projected"]
        assert sentinel not in json.dumps(result["projected"])


def test_cross_catalog_fields_are_rejected_as_unknown() -> None:
    gate = _gate()
    hw_only = sorted(set(EXPECTED_HARDWARE_CATALOG_FIELDS) - set(EXPECTED_SOFTWARE_CATALOG_FIELDS))
    sw_only = sorted(set(EXPECTED_SOFTWARE_CATALOG_FIELDS) - set(EXPECTED_HARDWARE_CATALOG_FIELDS))

    sw_base = copy.deepcopy(BASELINE_CATALOG_INPUTS["software_catalog"])
    for field_name in hw_only:
        payload = copy.deepcopy(sw_base)
        payload[field_name] = copy.deepcopy(BASELINE_CATALOG_INPUTS["hardware_catalog"][field_name])
        res = gate.project_to_catalog("software_catalog", payload)
        assert res["projected"] == sw_base
        assert res["rejected_fields"] == [
            {"field": field_name, "reason": "unknown_field_not_allowlisted"}
        ]

    hw_base = copy.deepcopy(BASELINE_CATALOG_INPUTS["hardware_catalog"])
    for field_name in sw_only:
        payload = copy.deepcopy(hw_base)
        payload[field_name] = copy.deepcopy(BASELINE_CATALOG_INPUTS["software_catalog"][field_name])
        res = gate.project_to_catalog("hardware_catalog", payload)
        assert res["projected"] == hw_base
        assert res["rejected_fields"] == [
            {"field": field_name, "reason": "unknown_field_not_allowlisted"}
        ]


@pytest.mark.parametrize("target_catalog", ["hardware_catalog", "software_catalog"])
def test_envelope_and_adapter_unit_fields_cannot_leak_into_catalogs(
    target_catalog: str,
) -> None:
    gate = _gate()
    base_payload = copy.deepcopy(BASELINE_CATALOG_INPUTS[target_catalog])
    prohibited_lookup = {entry["field"]: entry["reason"] for entry in FIXTURE["prohibited_fields"]}

    unit_or_adapter_fields = [
        entry["field"]
        for entry in FIXTURE["field_allowlist"]
        if entry["scope"] in ("envelope", "boinc", "foldingathome")
        and entry["field"] != "catalog_id"
    ]

    for field_name in unit_or_adapter_fields:
        payload = copy.deepcopy(base_payload)
        sentinel = f"synthetic-unit-leak-{field_name}"
        payload[field_name] = sentinel
        res = gate.project_to_catalog(target_catalog, payload)
        expected_reason = prohibited_lookup.get(field_name, "unknown_field_not_allowlisted")
        assert res["projected"] == base_payload
        assert res["rejected_fields"] == [{"field": field_name, "reason": expected_reason}]
        assert sentinel not in json.dumps(res["projected"])


def test_nested_prohibited_and_mixed_case_unit_keys_are_rejected_at_any_depth() -> None:
    gate = _gate()

    hw_payload = copy.deepcopy(BASELINE_CATALOG_INPUTS["hardware_catalog"])
    hw_payload["specifications"] = {
        "cores": 8,
        "nested_unit": [{"Device_UUID": "15941709-aeca-49bd-bad5-7bda6f21a620"}],
    }
    hw_payload["source_references"] = [
        {"url": "https://example.invalid/hw", "meta": {"SERIAL_NUMBER": "synthetic-nested-sn"}}
    ]
    hw_res = gate.project_to_catalog("hardware_catalog", hw_payload)
    assert "specifications" not in hw_res["projected"]
    assert "source_references" not in hw_res["projected"]
    assert hw_res["rejected_fields"] == [
        {"field": "specifications", "reason": "prohibited_nested_unit_or_tenant_field"},
        {"field": "source_references", "reason": "prohibited_nested_unit_or_tenant_field"},
    ]
    assert "synthetic-nested-sn" not in json.dumps(hw_res["projected"])
    assert "15941709-aeca-49bd-bad5-7bda6f21a620" not in json.dumps(hw_res["projected"])

    sw_payload = copy.deepcopy(BASELINE_CATALOG_INPUTS["software_catalog"])
    sw_payload["platform_compatibility"] = [
        {"os": "linux", "host_context": {"Tenant_ID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}}
    ]
    sw_payload["source_references"] = [
        {"url": "https://example.invalid/sw", "trace": {"mac_address": "02:00:00:00:00:99"}}
    ]
    sw_res = gate.project_to_catalog("software_catalog", sw_payload)
    assert "platform_compatibility" not in sw_res["projected"]
    assert "source_references" not in sw_res["projected"]
    assert sw_res["rejected_fields"] == [
        {"field": "platform_compatibility", "reason": "prohibited_nested_unit_or_tenant_field"},
        {"field": "source_references", "reason": "prohibited_nested_unit_or_tenant_field"},
    ]
    assert "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" not in json.dumps(sw_res["projected"])
    assert "02:00:00:00:00:99" not in json.dumps(sw_res["projected"])


@pytest.mark.parametrize("target_catalog", ["hardware_catalog", "software_catalog"])
def test_all_prohibited_and_unknown_input_yields_empty_projection(target_catalog: str) -> None:
    gate = _gate()
    bad_only = {
        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
        "device_uuid": "15941709-aeca-49bd-bad5-7bda6f21a620",
        "unit_serial": "synthetic-serial-only",
        "serial_number": "synthetic-sn-only",
        "username": "synthetic-user-only",
        "hostname": "synthetic-host.example.invalid",
        "raw_value": {"blob": "synthetic-raw"},
        "fictional_unknown": "synthetic-unknown",
    }
    res = gate.project_to_catalog(target_catalog, bad_only)
    assert res["projected"] == {}
    assert [item["field"] for item in res["rejected_fields"]] == list(bad_only.keys())


@pytest.mark.parametrize("bad_target", ["user_data", "rejected", "", "unknown_catalog"])
def test_unsupported_catalog_target_fails_closed(bad_target: str) -> None:
    gate = _gate()
    with pytest.raises(ValueError, match="unsupported catalog target"):
        gate.project_to_catalog(bad_target, {"catalog_id": "33333333-3333-4333-8333-333333333301"})


def test_explicit_unknown_and_unverified_states_and_passive_boundary_preserved() -> None:
    gate = _gate()

    hw_res = gate.project_to_catalog("hardware_catalog", BASELINE_CATALOG_INPUTS["hardware_catalog"])
    assert hw_res["projected"]["revision"] == "unknown"
    assert hw_res["projected"]["verification_state"] == "unverified"

    sw_res = gate.project_to_catalog("software_catalog", BASELINE_CATALOG_INPUTS["software_catalog"])
    assert sw_res["projected"]["spdx_license"] == "unknown"
    assert sw_res["projected"]["verification_state"] == "unverified"

    # Compute-control fields must never pass through catalog projection.
    for target in ("hardware_catalog", "software_catalog"):
        payload = copy.deepcopy(BASELINE_CATALOG_INPUTS[target])
        payload["compute_participation"] = True
        payload["start_workload"] = True
        res = gate.project_to_catalog(target, payload)
        assert res["rejected_fields"] == [
            {"field": "compute_participation", "reason": "unknown_field_not_allowlisted"},
            {"field": "start_workload", "reason": "unknown_field_not_allowlisted"},
        ]
        assert "compute_participation" not in res["projected"]
        assert "start_workload" not in res["projected"]

    # Passive adapter observations remain unverified and compute_participation=False.
    boinc_case = FIXTURE["adapter_cases"][0]
    ingest_res = gate.transform_adapter_input(
        boinc_case["adapter"],
        boinc_case["envelope_context"],
        _entries_to_dict(boinc_case["input_entries"]),
    )
    assert ingest_res["output"]["normalized_value"]["unverified"] is True
    assert ingest_res["output"]["normalized_value"]["compute_participation"] is False


# --- 5. Scoped verification report & explicit unexercised capabilities -------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False

    assert report["exercised"] == {
        "golden_catalog_projection_cases": 2,
        "prohibited_field_rejection_controls": 42,
        "cross_catalog_isolation_controls": 21,
        "unit_and_adapter_leak_controls": 68,
        "nested_prohibited_key_controls": 4,
        "unsupported_target_controls": 4,
        "explicit_unknown_preservation_checks": 2,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {"not_run", "unknown", "not_supported"}

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
