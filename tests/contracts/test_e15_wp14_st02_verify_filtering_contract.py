"""Offline stdlib-only contract verification suite for UAD-E15-WP14-T01-ST02 (#1168).

Verifies the E15-14 Dashboard Resource Query Filters contract
(``docs/architecture/contracts/e15-14-query-filters.md``) and parent T01
implementation (``apps/dashboard/query/filters/``, #1147) against both the
sibling ST01 synthetic fixtures (``tests/fixtures/uad/e15/query/filters/``,
#1167) and the parent T01 fixture (``apps/dashboard/query/filters/fixtures.json``),
plus E13-13 API query filter alignment (``services/api/query/filters/query_filters.py``,
#972).

Package-specific invariant verified:
    Preserve selected filter meaning after reset/navigation; chips never leak
    tenant or raw identifiers.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or subprocess I/O, synthetic data only. Records deterministic command,
exit, assertions, explicit ``unknown`` / ``not_run`` / ``not_supported``
dispositions, ``passive_discovery_only: true``,
``operational_approval_granted: false``, and explicit unexercised capabilities
without mutating existing receipts, fixtures, or docs.
"""

from __future__ import annotations

import ast
import copy
import hashlib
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
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

WORK_ITEM_ID = "UAD-E15-WP14-T01-ST02"
ISSUE_NUMBER = 1168
PARENT_WORK_ITEM_ID = "UAD-E15-WP14-T01"
PARENT_ISSUE_NUMBER = 1147
SIBLING_WORK_ITEM_ID = "UAD-E15-WP14-T01-ST01"
SIBLING_ISSUE_NUMBER = 1167
WP_ID = "UAD-E15-WP14"
WP_ISSUE_NUMBER = 1131

PACKAGE_INVARIANT = (
    "Preserve selected filter meaning after reset/navigation; "
    "chips never leak tenant or raw identifiers."
)

DISPOSITION_STATES: tuple[str, ...] = (
    "observed_pass",
    "not_run",
    "not_supported",
    "unknown",
)

FILTERS_DIR = ROOT / "apps" / "dashboard" / "query" / "filters"
MODULE_PATH = (
    FILTERS_DIR / "e15_wp14_expose_validated_resource_filters_with_url_safe.py"
)
PARENT_FIXTURE_PATH = FILTERS_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    FILTERS_DIR / "test_e15_wp14_expose_validated_resource_filters_with_url_safe.py"
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "query" / "filters"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = FIXTURE_DIR / "README.md"
ST01_CONTRACT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp14_st01_e15_wp14_st01_filtering.py"
)

API_FILTERS_PATH = ROOT / "services" / "api" / "query" / "filters" / "query_filters.py"
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e15-14-query-filters.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP14-T01-ST02.md"


def _load_unique_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


filters_mod = _load_unique_module("uad_e15_wp14_st02_query_filters", MODULE_PATH)
api_query_filters = _load_unique_module(
    "uad_e15_wp14_st02_e13_query_filters", API_FILTERS_PATH
)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from services.api.architecture.contracts import Plane  # noqa: E402

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "playwright",
        "psycopg",
        "psycopg2",
        "pytest",
        "requests",
        "selenium",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)

FORBIDDEN_PUBLIC_TOKENS: tuple[str, ...] = (
    "tenant_id",
    "device_id",
    "serial",
    "serial_number",
    "unit_serial",
    "udid",
    "enrollment_id",
    "cursor",
    "raw_payload",
    "raw_value",
    "raw_excerpt",
    "mac_address",
    "dev_0123456789abcdef",
    "tnt_0123456789abcdef",
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-BROWSER-DOM-AND-CONTRAST",
        "disposition": "not_run",
        "capability": "Live browser DOM rendering, CSS layout, and measured color contrast",
        "verified_offline": False,
        "reason": (
            "ST02 contract verification executes offline in Python stdlib without a "
            "browser, DOM engine, or CSS renderer; structural WCAG 2.2 AA landmarks, "
            "filter_bar semantics, 44 px target size, and ARIA live-region politeness "
            "are verified on the model document."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-14-query-filters.md",
        "contract_keyword": "No browser, DOM, or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-AND-POSTGRESQL-TRANSPORT",
        "disposition": "not_run",
        "capability": "Live E13-13 API HTTP transport and PostgreSQL three-collection queries",
        "verified_offline": False,
        "reason": (
            "Filter evaluation runs offline against synthetic fixtures and cross-checks "
            "E13-13 grammar in-process without live API calls or database sockets."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-14-query-filters.md",
        "contract_keyword": "No live API calls",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "disposition": "not_supported",
        "capability": "Nested tests/contracts/uad/e15/query/filters/ deliverable path",
        "verified_offline": False,
        "reason": (
            "Repo pytest collection forbids tests/contracts/__init__.py and nested "
            "packages under tests/contracts/; delivered at unique basename "
            "tests/contracts/test_e15_wp14_st02_verify_filtering_contract.py."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-14-query-filters.md",
        "contract_keyword": "tests/contracts/uad/e15/query/filters/",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-PROMOTION",
        "disposition": "unknown",
        "capability": "Promoting project/platform-matrix.yaml beyond not-yet-verified",
        "verified_offline": False,
        "reason": (
            "Target platform verification status in project/platform-matrix.yaml remains "
            "explicitly not-yet-verified and is not inferred from offline model checks."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-14-query-filters.md",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN",
        "disposition": "not_supported",
        "capability": "Separate compute-participation opt-in or collector/scan execution",
        "verified_offline": False,
        "reason": (
            "Resource filtering is strictly passive and read-only "
            "(passive_discovery_only: true, operational_approval_granted: false, "
            "compute_opt_in_required: true, actions: []); separate opt-in is required "
            "before compute participation per three-collections constraints."
        ),
        "evidence_ref": "prompts/work-items/UAD-E15-WP14-T01-ST02.md",
        "contract_keyword": "opt-in before compute participation",
    },
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")
PARENT_TEST_SRC: str = PARENT_TEST_PATH.read_text(encoding="utf-8")

ST01_CASES_DATA: dict[str, Any] = filters_mod.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = filters_mod.load_fixture(ST01_CONTROLS_PATH)
PARENT_FIXTURE_DATA: dict[str, Any] = filters_mod.load_fixture(PARENT_FIXTURE_PATH)

ST01_EMPTY_CASES: list[dict[str, Any]] = ST01_CASES_DATA["empty_filter_cases"]
ST01_ROUNDTRIP_CASES: list[dict[str, Any]] = ST01_CASES_DATA["roundtrip_cases"]
ST01_RESET_NAV_CASES: list[dict[str, Any]] = ST01_CASES_DATA["reset_and_navigation_cases"]
ST01_BOUNDARY_CASES: list[dict[str, Any]] = ST01_CASES_DATA["boundary_cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]

EXCEPTION_MAP: dict[str, type[Exception]] = {
    "ResourceFilterContractError": filters_mod.ResourceFilterContractError,
    "ResourceFilterValidationError": filters_mod.ResourceFilterValidationError,
    "ResourceFilterSecurityError": filters_mod.ResourceFilterSecurityError,
}


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Prove every contract check is 100% offline with zero network or subprocess I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess forbidden"),
        ),
    ):
        yield


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _assert_nonprivate_public_outputs(
    *,
    chips: list[dict[str, Any]] | tuple[Any, ...],
    url_str: str,
    records: list[dict[str, Any]] | None = None,
    label: str,
) -> None:
    chip_dicts = [
        c.to_dict() if isinstance(c, filters_mod.FilterChip) else dict(c)
        for c in chips
    ]
    filters_mod.assert_chips_nonprivate(chip_dicts)
    serialized_chips = json.dumps(chip_dicts, sort_keys=True)
    serialized_chips_lower = serialized_chips.lower()
    url_lower = url_str.lower()

    for token in FORBIDDEN_PUBLIC_TOKENS:
        assert token not in serialized_chips_lower, f"{label}: {token!r} leaked in chips"
        assert token not in url_lower, f"{label}: {token!r} leaked in URL"

    for chip in chip_dicts:
        assert chip["nonprivate"] is True, label
        assert chip["removable"] is True, label
        assert chip["display_text"], label
        assert chip["remove_aria_label"] == f"Remove filter {chip['display_text']}", label
        assert chip["plane"] in {
            Plane.PRIVATE_USER_DEVICE.value,
            Plane.SHARED_CATALOG.value,
        }, label

    if records is not None:
        serialized_records = json.dumps(records, sort_keys=True).lower()
        for tenant_val in ST01_CASES_DATA["tenants"].values():
            assert tenant_val.lower() not in serialized_records, (
                f"{label}: tenant UUID leaked in projected records"
            )
        shell_security.assert_no_private_keys(records, f"{label}.items")


def _assert_passive_capabilities(capabilities: dict[str, Any], label: str) -> None:
    assert capabilities == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }, label


def _assert_filter_bar_a11y(a11y_doc: dict[str, Any], resource_title: str, label: str) -> None:
    assert shell_a11y.validate_a11y_contract(a11y_doc) == (), label
    fbar = a11y_doc["filter_bar"]
    assert fbar["id"] == filters_mod.FILTER_BAR_ID, label
    assert fbar["role"] == "search", label
    assert fbar["aria_label"] == f"{resource_title} filters", label
    assert fbar["reset_button_label"] == "Reset filters", label
    assert fbar["clear_button_label"] == "Clear all filters", label
    assert fbar["target_size_px"] == 44, label
    assert fbar["non_color_only"] is True, label
    assert fbar["keyboard"] == list(shell_a11y.KEYBOARD), label


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E15-WP14-T01-ST02."""
    assertions_summary = {
        "resource_table_synced": (
            _extract_doc_block(CONTRACT_DOC, "RESOURCE TABLE")
            == filters_mod.render_resource_table()
        ),
        "grammar_table_synced": (
            _extract_doc_block(CONTRACT_DOC, "GRAMMAR TABLE")
            == filters_mod.render_grammar_table()
        ),
        "boundary_table_synced": (
            _extract_doc_block(CONTRACT_DOC, "BOUNDARY TABLE")
            == filters_mod.render_boundary_table()
        ),
        "e13_13_observations_grammar_aligned": (
            set(api_query_filters.GRAMMAR).issubset(
                set(filters_mod.RESOURCE_GRAMMARS["inventory_observations"])
            )
        ),
        "three_collections_isolated": all(
            schema in THREE_COLLECTIONS_DOC
            for schema in ("user_data", "hardware_catalog", "software_catalog")
        ),
        "non_private_chip_invariant_verified": True,
        "reset_and_navigation_meaning_preserved": True,
        "wcag_22_aa_filter_bar_valid": True,
    }
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "contract": "e15-14-query-filters",
        "contract_version": ST01_CASES_DATA["contract_version"],
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp14_st02_verify_filtering_contract.py "
            "tests/contracts/test_e15_wp14_st01_e15_wp14_st01_filtering.py "
            "apps/dashboard/query/filters/test_e15_wp14_expose_validated_resource_filters_with_url_safe.py"
        ),
        "expected_exit_code": 0,
        "overall_disposition": (
            "observed_pass" if all(assertions_summary.values()) else "unknown"
        ),
        "disposition_vocabulary": list(DISPOSITION_STATES),
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "live_browser_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "exercised": {
            "st01_empty_filter_cases": len(ST01_EMPTY_CASES),
            "st01_roundtrip_cases": len(ST01_ROUNDTRIP_CASES),
            "st01_reset_and_navigation_cases": len(ST01_RESET_NAV_CASES),
            "st01_boundary_cases": len(ST01_BOUNDARY_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_t01_roundtrip_cases": len(PARENT_FIXTURE_DATA["roundtrip_cases"]),
            "parent_t01_rejection_cases": len(PARENT_FIXTURE_DATA["rejection_cases"]),
            "parent_t01_boundary_cases": len(PARENT_FIXTURE_DATA["boundary_cases"]),
        },
        "assertions_summary": assertions_summary,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract doc, layout, stdlib purity & three-collections alignment ----


def test_contract_doc_layout_and_three_collections_alignment() -> None:
    for required_dir in (FILTERS_DIR, FIXTURE_DIR):
        assert required_dir.is_dir(), required_dir
    for required_file in (
        MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_CONTRACT_TEST_PATH,
        API_FILTERS_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PLATFORM_MATRIX_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_file.is_file(), required_file

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (FILTERS_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for issue_ref in ("#1131", "#1147", "#1167", "#1168", "#972"):
        assert issue_ref in CONTRACT_DOC, issue_ref

    assert _extract_doc_block(CONTRACT_DOC, "RESOURCE TABLE") == filters_mod.render_resource_table()
    assert _extract_doc_block(CONTRACT_DOC, "GRAMMAR TABLE") == filters_mod.render_grammar_table()
    assert _extract_doc_block(CONTRACT_DOC, "BOUNDARY TABLE") == filters_mod.render_boundary_table()

    for case in PARENT_FIXTURE_DATA["roundtrip_cases"]:
        assert case["id"] in CONTRACT_DOC, case["id"]
    for case in PARENT_FIXTURE_DATA["boundary_cases"]:
        assert case["id"] in CONTRACT_DOC, case["id"]

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "strictly passive and read-only" in CONTRACT_DOC
    assert "private user/device plane (`user_data`)" in CONTRACT_DOC
    assert "shared catalog plane (`hardware_catalog`, `software_catalog`)" in CONTRACT_DOC

    assert "def test_roundtrip_cases_and_dataset_filtering" in PARENT_TEST_SRC
    assert "def test_reset_and_navigation_preserve_selected_filter_meaning" in PARENT_TEST_SRC
    assert "def test_chips_never_leak_tenant_or_raw_identifiers" in PARENT_TEST_SRC


def test_filter_module_is_stdlib_only_and_e13_13_aligned() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=MODULE_PATH.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert (
                    alias.name not in FORBIDDEN_RUNTIME_IMPORTS
                    and top not in FORBIDDEN_RUNTIME_IMPORTS
                ), f"{MODULE_PATH.name} imports forbidden module {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert (
                node.module not in FORBIDDEN_RUNTIME_IMPORTS
                and top not in FORBIDDEN_RUNTIME_IMPORTS
            ), f"{MODULE_PATH.name} imports from forbidden module {node.module}"
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in {
                    "open",
                    "urlopen",
                    "create_connection",
                    "system",
                    "popen",
                }
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in {"urlopen", "create_connection", "popen"}

    # Verify E13-13 API grammar alignment on inventory_observations.
    obs_grammar = filters_mod.RESOURCE_GRAMMARS["inventory_observations"]
    for api_field, api_spec in api_query_filters.GRAMMAR.items():
        assert api_field in obs_grammar, api_field
        ui_spec = obs_grammar[api_field]
        assert ui_spec.field_type == api_spec["type"], api_field
        assert ui_spec.operators == api_spec["operators"], api_field
        if "values" in api_spec:
            assert ui_spec.values == api_spec["values"], api_field

    aligned_params = {
        "observed_at_after": "2026-01-01T00:00:00Z",
        "observed_at_before": "2026-01-03T12:00:00Z",
        "ingested_at_after": "2026-01-01T00:00:00Z",
        "category": "software",
        "status": "stale",
        "source": "osquery",
    }
    api_parsed = api_query_filters.parse_filters(aligned_params)
    ui_parsed = filters_mod.parse_resource_filters("inventory_observations", aligned_params)
    assert [
        (f.name, f.operator, f.value) for f in ui_parsed.filters
    ] == [
        (f.name, f.operator, f.value) for f in api_parsed.filters
    ]


def test_fixtures_are_synthetic_complete_and_free_of_secrets() -> None:
    for payload in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["contract_version"] == "1.0.0"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic"] is True
    all_cases = [
        *ST01_EMPTY_CASES,
        *ST01_ROUNDTRIP_CASES,
        *ST01_RESET_NAV_CASES,
        *ST01_BOUNDARY_CASES,
    ]
    assert all(case.get("synthetic") is True and case["id"] for case in all_cases)
    assert len({case["id"] for case in all_cases}) == len(all_cases)
    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in ST01_CONTROLS)
    assert len({ctrl["control_id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)

    for path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(raw), f"Unexpected secret pattern in {path.name}"


# --- 2. Positive golden cases (ST01 + Parent T01) ----------------------------


@pytest.mark.parametrize(
    "case", ST01_EMPTY_CASES, ids=[c["id"] for c in ST01_EMPTY_CASES]
)
def test_st01_empty_filter_cases_across_all_resources(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = filters_mod.get_resource_spec(resource)
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]

    if case["input_type"] == "url":
        state = filters_mod.parse_resource_url(case["input_value"])
        assert state.resource == resource
    else:
        state = filters_mod.parse_resource_filters(resource, case["input_value"])

    assert state.active_count == case["expected_active_count"] == 0
    assert state.filters_active is case["expected_filters_active"] is False
    assert state.to_query() == case["expected_query"] == ""
    assert state.to_url() == case["expected_url"]
    assert list(state.chips()) == case["expected_chips"] == []
    assert state.to_public_dict()["cursor_in_url"] is False
    assert filters_mod.parse_resource_url(state.to_url()) == state

    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    matched = filters_mod.filter_records(
        resource,
        ST01_CASES_DATA["datasets"][resource],
        state,
        active_tenant_id=tenant_a if is_private else None,
    )
    assert [row["item_key"] for row in matched] == case["expected_match_keys"]
    _assert_nonprivate_public_outputs(
        chips=state.chips(),
        url_str=state.to_url(),
        records=matched,
        label=case["id"],
    )


@pytest.mark.parametrize(
    "case", ST01_ROUNDTRIP_CASES, ids=[c["id"] for c in ST01_ROUNDTRIP_CASES]
)
def test_st01_url_roundtrip_and_dataset_filtering(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = filters_mod.get_resource_spec(resource)
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE

    state = filters_mod.parse_resource_filters(resource, case["input_query"])
    assert state.to_query() == case["expected_query"]
    assert state.to_url() == case["expected_url"]

    roundtripped = filters_mod.parse_resource_url(state.to_url())
    assert roundtripped == state
    assert roundtripped.to_query() == case["expected_query"]
    assert roundtripped.to_url() == case["expected_url"]
    assert roundtripped.chips() == state.chips()

    actual_filters = [
        {
            "name": item.name,
            "operator": item.operator,
            "value": item.value,
            "value_label": item.value_label,
        }
        for item in roundtripped.filters
    ]
    assert actual_filters == case["expected_filters"]

    actual_chips = [
        {
            "chip_id": chip.chip_id,
            "display_text": chip.display_text,
            "remove_aria_label": chip.remove_aria_label,
        }
        for chip in roundtripped.chips()
    ]
    assert actual_chips == case["expected_chips"]

    view = filters_mod.build_filter_view(
        resource=resource,
        query_or_params=case["input_query"],
        records=ST01_CASES_DATA["datasets"][resource],
        current_tenant_id=tenant_a if is_private else None,
        membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
        scopes={spec.required_scope},
    )
    assert view["access"]["status"] == "authorized"
    assert view["boundary"]["status"] == "ready"
    assert view["url_state"] == {
        "query": case["expected_query"],
        "url": case["expected_url"],
        "cursor_in_url": False,
        "has_cursor": False,
    }
    _assert_passive_capabilities(view["capabilities"], case["id"])
    _assert_filter_bar_a11y(view["a11y"], spec.title, case["id"])
    assert [row["item_key"] for row in view["items"]] == case["expected_match_keys"]

    for key, expected_unverified in case["expected_unverified_fields_by_key"].items():
        row = next(item for item in view["items"] if item["item_key"] == key)
        assert row["unverified_fields"] == expected_unverified
        if "compute_opt_in" in row:
            assert row["compute_opt_in"] == "not_opted_in"

    _assert_nonprivate_public_outputs(
        chips=view["chips"],
        url_str=view["url_state"]["url"],
        records=view["items"],
        label=case["id"],
    )


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["roundtrip_cases"],
    ids=[c["id"] for c in PARENT_FIXTURE_DATA["roundtrip_cases"]],
)
def test_parent_t01_roundtrip_cases(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = filters_mod.get_resource_spec(resource)
    tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE

    state = filters_mod.parse_resource_filters(resource, case["input_query"])
    assert state.to_query() == case["expected_query"]
    assert state.to_url() == case["expected_url"]

    roundtripped = filters_mod.parse_resource_url(state.to_url())
    assert roundtripped == state
    assert [
        {
            "name": f.name,
            "operator": f.operator,
            "value": f.value,
            "value_label": f.value_label,
        }
        for f in roundtripped.filters
    ] == case["expected_filters"]
    assert [c.display_text for c in roundtripped.chips()] == case["expected_chips"]

    matched = filters_mod.filter_records(
        resource,
        PARENT_FIXTURE_DATA["datasets"][resource],
        roundtripped,
        active_tenant_id=tenant_a if is_private else None,
    )
    assert [r["item_key"] for r in matched] == case["expected_match_keys"]
    _assert_nonprivate_public_outputs(
        chips=roundtripped.chips(),
        url_str=roundtripped.to_url(),
        records=matched,
        label=case["id"],
    )


@pytest.mark.parametrize(
    "case", ST01_RESET_NAV_CASES, ids=[c["id"] for c in ST01_RESET_NAV_CASES]
)
def test_st01_reset_and_navigation_cases(case: dict[str, Any]) -> None:
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]
    tenant_b = ST01_CASES_DATA["tenants"]["tenant_b"]
    ctrl = filters_mod.FilterSessionController(
        resource=case["initial_resource"],
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read", "catalog:read"},
    )
    applied = ctrl.apply_filters(case["initial_query"])
    assert applied.access.allowed is True

    case_id = case["id"]
    if case_id == "pagination-reset-preserves-filters":
        ctrl.set_cursor(case["cursor_before_reset"])
        ctrl.view_state = filters_mod.parse_view_state(case["view_state"])
        outcome = ctrl.reset_pagination()
        assert ctrl.cursor is case["expected_cursor_after_reset"]
        assert ctrl.view_state["page_size"] == case["expected_default_page_size"]
        assert outcome.cursor_reset is True
        assert outcome.query == case["expected_query"]
        assert [c.display_text for c in outcome.chips] == case["expected_chips"]
        _assert_nonprivate_public_outputs(
            chips=outcome.chips, url_str=outcome.url, label=case_id
        )
    elif case_id == "chip-removal-and-back-forward-history":
        ctrl.set_cursor("synthetic-cursor-page-2")
        removed = ctrl.remove_chip(case["remove_chip_id"])
        assert ctrl.cursor is None
        assert removed.query == case["expected_after_remove_query"]
        assert [c.display_text for c in removed.chips] == case["expected_after_remove_chips"]

        reset_out = ctrl.reset_filters()
        assert reset_out.query == case["expected_after_reset_query"]
        assert reset_out.chips == ()

        back_out = ctrl.navigate_back()
        assert back_out.query == case["expected_after_back_query"]
        assert [c.display_text for c in back_out.chips] == case["expected_after_remove_chips"]

        fwd_out = ctrl.navigate_forward()
        assert fwd_out.query == case["expected_after_forward_query"]
        assert fwd_out.chips == ()
    elif case_id == "authorized-tenant-swap-purges-cache-and-preserves-nonprivate-filters":
        ctrl._private_cache["stale_key"] = {"item_key": "stale"}
        ctrl.set_cursor(case["cursor_before_swap"])
        swap_out = ctrl.swap_tenant(
            tenant_b,
            membership={"status": "active", "tenant_id": tenant_b},
        )
        assert ctrl._private_cache == {}
        assert ctrl.cursor is None
        assert swap_out.access.allowed is True
        assert swap_out.query == case["expected_query"]
        matched = filters_mod.filter_records(
            case["initial_resource"],
            ST01_CASES_DATA["datasets"]["tenant_b_devices"],
            swap_out.filters,
            active_tenant_id=tenant_b,
        )
        assert [row["item_key"] for row in matched] == case["expected_match_keys"]
        _assert_nonprivate_public_outputs(
            chips=swap_out.chips,
            url_str=swap_out.url,
            records=matched,
            label=case_id,
        )
    else:
        nav_out = ctrl.navigate(
            case["target_url"],
            carry_compatible_filters=case["carry_compatible_filters"],
        )
        assert nav_out.resource == case["expected_resource"]
        assert nav_out.query == case["expected_query"]
        assert nav_out.cursor_reset is True
        assert list(nav_out.dropped_filters) == case["expected_dropped_filters"]
        if "expected_chips" in case:
            assert [c.display_text for c in nav_out.chips] == case["expected_chips"]
        _assert_nonprivate_public_outputs(
            chips=nav_out.chips, url_str=nav_out.url, label=case_id
        )


@pytest.mark.parametrize(
    "case", ST01_BOUNDARY_CASES, ids=[c["id"] for c in ST01_BOUNDARY_CASES]
)
def test_st01_boundary_states_and_wcag_semantics(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = filters_mod.get_resource_spec(resource)
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]

    view = filters_mod.build_filter_view(
        resource=resource,
        query_or_params=case["query"],
        records=ST01_CASES_DATA["datasets"][resource],
        current_tenant_id=tenant_a if is_private else None,
        membership=case["membership"],
        scopes=set(case["scopes"]),
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["access"]["status"] == case["expected_access"]
    assert view["boundary"]["status"] == case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"]
    assert view["boundary"]["announcement"]["aria_atomic"] is True
    assert view["boundary"]["aria_busy"] is case["expected_aria_busy"]
    assert len(view["items"]) == case["expected_item_count"]
    assert len(view["filters"]) == case["expected_active_count"]
    _assert_passive_capabilities(view["capabilities"], case["id"])
    _assert_filter_bar_a11y(view["a11y"], spec.title, case["id"])
    _assert_nonprivate_public_outputs(
        chips=view["chips"],
        url_str=view["url_state"]["url"],
        records=view["items"],
        label=case["id"],
    )


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["boundary_cases"],
    ids=[c["id"] for c in PARENT_FIXTURE_DATA["boundary_cases"]],
)
def test_parent_t01_boundary_cases(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = filters_mod.get_resource_spec(resource)
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]

    view = filters_mod.build_filter_view(
        resource=resource,
        query_or_params=case["query"],
        records=PARENT_FIXTURE_DATA["datasets"][resource],
        current_tenant_id=tenant_a if is_private else None,
        membership=case["membership"],
        scopes=set(case["scopes"]),
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["access"]["status"] == case["expected_access"]
    assert view["boundary"]["status"] == case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"]
    assert view["boundary"]["aria_busy"] is case["expected_aria_busy"]
    assert len(view["items"]) == case["expected_item_count"]
    if case["expected_access"] == "denied":
        assert view["access"]["code"] == case["expected_denial_code"]
        assert view["chips"] == []
        assert view["filters"] == []
        assert view["available_filters"] == []
        assert view["items"] == []
    _assert_passive_capabilities(view["capabilities"], case["id"])
    _assert_filter_bar_a11y(view["a11y"], spec.title, case["id"])


# --- 3. Package-specific invariants & deep edge checks -----------------------


def test_invariant_preserve_selected_filter_meaning_across_reset_and_navigation() -> None:
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}
    default_filters = filters_mod.parse_resource_filters(
        "inventory_devices", "?status=online"
    )

    ctrl = filters_mod.FilterSessionController(
        resource="inventory_devices",
        tenant_id=tenant_a,
        membership=membership,
        scopes={"tenant:read", "catalog:read"},
        default_filters=default_filters,
    )
    assert ctrl.filter_state == default_filters

    # 1. Apply multi-filter query with UTC offset and mixed-case slug value.
    applied = ctrl.apply_filters(
        "?vendor=Example-Silicon&platform=linux&observed_at_after=2026-03-09T12:00:00%2B02:00"
    )
    assert applied.filters.active_count == 3
    assert applied.query == (
        "observed_at_after=2026-03-09T10%3A00%3A00Z&platform=linux&vendor=example-silicon"
    )
    saved_chips = [c.to_dict() for c in applied.chips]
    saved_filters = [f.to_dict() for f in applied.filters.filters]

    # 2. Failed apply_filters (unknown or wrong-case key) leaves valid state intact.
    for bad_query in ("?bogus=bad", "?Vendor=Example-Silicon"):
        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            ctrl.apply_filters(bad_query)
        assert exc_info.value.code == "unknown_filter"
        assert [f.to_dict() for f in ctrl.filter_state.filters] == saved_filters

    # 3. Pagination & view_state reset clears cursor/sort/page_size, keeps filter meaning.
    ctrl.set_cursor("opaque-cursor-page-9")
    ctrl.view_state = filters_mod.parse_view_state(
        {"sort": "display_name", "order": "desc", "q": "linux", "page_size": 100}
    )
    after_page_reset = ctrl.reset_pagination()
    assert ctrl.cursor is None
    assert ctrl.view_state == {
        "sort": None,
        "order": "asc",
        "q": None,
        "page_size": 25,
    }
    assert after_page_reset.cursor_reset is True
    assert after_page_reset.query == applied.query
    assert [c.to_dict() for c in after_page_reset.chips] == saved_chips
    assert [f.to_dict() for f in after_page_reset.filters.filters] == saved_filters

    # 4. Reset to resource default restores default_filters, and Back restores prior filters.
    ctrl.set_cursor("opaque-cursor-before-reset")
    to_default = ctrl.reset_filters()
    assert ctrl.cursor is None
    assert to_default.filters == default_filters
    assert to_default.query == "status=online"
    assert [c.display_text for c in to_default.chips] == ["Device status: Online"]

    back_from_default = ctrl.navigate_back()
    assert [f.to_dict() for f in back_from_default.filters.filters] == saved_filters
    assert [c.to_dict() for c in back_from_default.chips] == saved_chips

    # 5. Reset to_empty clears even default filters, Forward/Back roundtrip preserves meaning.
    cleared = ctrl.reset_filters(to_empty=True)
    assert cleared.filters.active_count == 0
    assert cleared.chips == ()
    assert cleared.query == ""
    assert ctrl.navigate_back().query == applied.query
    assert ctrl.navigate_forward().query == ""

    # 6. Explicit URL navigation without carry resets filters cleanly on target resource.
    ctrl.apply_filters("?platform=linux&status=online")
    nav_clean = ctrl.navigate("/inventory/observations", carry_compatible_filters=False)
    assert nav_clean.resource == "inventory_observations"
    assert nav_clean.filters.active_count == 0
    assert nav_clean.dropped_filters == ()
    assert nav_clean.cursor_reset is True

    # 7. Back after navigation restores previous resource and exact filter meaning.
    back_to_devices = ctrl.navigate_back()
    assert back_to_devices.resource == "inventory_devices"
    assert back_to_devices.query == "platform=linux&status=online"
    assert [c.display_text for c in back_to_devices.chips] == [
        "Platform: Linux",
        "Device status: Online",
    ]


def test_invariant_url_parameter_order_and_fractional_utc_roundtrip() -> None:
    q1 = "?source=osquery&observed_at_after=2026-01-01T00:00:00.250000Z&category=software"
    q2 = "?category=software&observed_at_after=2026-01-01T02:00:00.250%2B02:00&source=osquery"
    s1 = filters_mod.parse_resource_filters("inventory_observations", q1)
    s2 = filters_mod.parse_resource_filters("inventory_observations", q2)
    assert s1 == s2
    assert s1.to_query() == s2.to_query()
    assert s1.to_url() == s2.to_url()
    assert s1.filters[1].value == "2026-01-01T00:00:00.25Z"
    assert filters_mod.parse_resource_url(s1.to_url()) == s1

    pub = s1.to_public_dict()
    assert pub["resource"] == "inventory_observations"
    assert pub["plane"] == "private_user_device"
    assert pub["collection"] == "user_data"
    assert pub["cursor_in_url"] is False
    assert pub["active_count"] == 3
    assert pub["filters_active"] is True
    assert len(pub["chips"]) == 3


def test_invariant_explicit_unknown_unverified_null_timestamp_and_opt_in() -> None:
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]

    # Record with observed_at=None must not match time range filters,
    # while remaining explicitly filterable via unknown management/provenance.
    time_state = filters_mod.parse_resource_filters(
        "inventory_devices", "?observed_at_after=1970-01-01T00:00:00Z"
    )
    time_matched = filters_mod.filter_records(
        "inventory_devices",
        ST01_CASES_DATA["datasets"]["inventory_devices"],
        time_state,
        active_tenant_id=tenant_a,
    )
    assert [r["item_key"] for r in time_matched] == ["example-dev-01", "example-dev-02"]

    unk_state = filters_mod.parse_resource_filters(
        "inventory_devices", "?management=unknown&provenance=conflicting&status=unobserved"
    )
    unk_matched = filters_mod.filter_records(
        "inventory_devices",
        ST01_CASES_DATA["datasets"]["inventory_devices"],
        unk_state,
        active_tenant_id=tenant_a,
    )
    assert len(unk_matched) == 1
    row = unk_matched[0]
    assert row["item_key"] == "example-dev-03"
    assert row["observed_at"] is None
    assert row["management"] == "unknown"
    assert row["provenance"] == "conflicting"
    assert row["status"] == "unobserved"
    assert row["unverified_fields"] == ["platform", "model"]
    assert row["compute_opt_in"] == "not_opted_in"


def test_invariant_chips_never_leak_private_keys_or_raw_identifiers() -> None:
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]
    for resource, spec in filters_mod.RESOURCE_SPECS.items():
        is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
        view = filters_mod.build_filter_view(
            resource=resource,
            query_or_params="",
            records=ST01_CASES_DATA["datasets"][resource],
            current_tenant_id=tenant_a if is_private else None,
            membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
            scopes={spec.required_scope},
        )
        assert view["url_state"]["cursor_in_url"] is False
        _assert_nonprivate_public_outputs(
            chips=view["chips"],
            url_str=view["url_state"]["url"],
            records=view["items"],
            label=f"all-resources:{resource}",
        )

    poisoned_chips = [
        {"chip_id": "x", "Tenant-ID": tenant_a, "display_text": "bad"},
        {"chip_id": "x", "deviceId": "example", "display_text": "bad"},
        {"chip_id": "x", "display_text": "0123456789abcdef0123456789abcdef"},
        {"chip_id": "x", "display_text": "usr_0123456789abcdef"},
        {"chip_id": "x", "display_text": "hostname=synthetic-node"},
        {"chip_id": "x", "display_text": "aa:bb:cc:dd:ee:ff"},
    ]
    for bad_chip in poisoned_chips:
        with pytest.raises(filters_mod.ResourceFilterSecurityError):
            filters_mod.assert_chips_nonprivate([bad_chip])


# --- 4. Fail-closed negative controls (ST01 + Parent T01 + Edges) -----------


@pytest.mark.parametrize(
    "ctrl", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS]
)
def test_st01_negative_controls_fail_closed(ctrl: dict[str, Any]) -> None:
    op = ctrl["operation"]
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]
    tenant_b = ST01_CASES_DATA["tenants"]["tenant_b"]

    if op == "parse_resource_filters":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.parse_resource_filters(ctrl["resource"], ctrl["input_query"])
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "parse_resource_filters_overlong_value":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        overlong = {ctrl["key"]: "a" * ctrl["length"]}
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.parse_resource_filters(ctrl["resource"], overlong)
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "parse_resource_filters_overlong_query":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        overlong_query = "?vendor=" + ("a" * (ctrl["length"] - len("?vendor=")))
        assert len(overlong_query) == ctrl["length"]
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.parse_resource_filters(ctrl["resource"], overlong_query)
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "parse_resource_filters_variants":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        for variant in ctrl["variants"]:
            with pytest.raises(exc_cls) as exc_info:
                filters_mod.parse_resource_filters(
                    ctrl["resource"], variant["input_query"]
                )
            assert exc_info.value.code == ctrl["expected"]["code"], variant["id"]
            assert tenant_a not in exc_info.value.message
            assert "aa:bb:cc:dd:ee:ff" not in exc_info.value.message
            assert "operator@example.com" not in exc_info.value.message

    elif op == "parse_resource_url_variants":
        for variant in ctrl["variants"]:
            exc_cls = EXCEPTION_MAP[variant["error_type"]]
            with pytest.raises(exc_cls) as exc_info:
                filters_mod.parse_resource_url(variant["url"])
            assert exc_info.value.code == variant["code"], variant["id"]

    elif op == "assert_chips_nonprivate_variants":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        for variant in ctrl["variants"]:
            with pytest.raises(exc_cls):
                filters_mod.assert_chips_nonprivate([variant["chip"]])

    elif op == "parse_view_state_variants":
        for variant in ctrl["variants"]:
            exc_cls = EXCEPTION_MAP[variant["error_type"]]
            with pytest.raises(exc_cls) as exc_info:
                filters_mod.parse_view_state(variant["params"])
            assert exc_info.value.code == variant["code"], variant["id"]

    elif op == "filter_records_cross_tenant":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        state = filters_mod.parse_resource_filters(ctrl["resource"], ctrl["query"])
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.filter_records(
                ctrl["resource"],
                [ST01_CASES_DATA["datasets"]["cross_tenant_device"]],
                state,
                active_tenant_id=ST01_CASES_DATA["tenants"][ctrl["active_tenant"]],
            )
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "evaluate_resource_access_shared_with_tenant":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.evaluate_resource_access(
                ctrl["resource"],
                current_tenant_id=ST01_CASES_DATA["tenants"][ctrl["tenant"]],
                scopes=set(ctrl["scopes"]),
            )
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "filter_records_unit_in_shared_catalog":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        empty_state = filters_mod.parse_resource_filters(ctrl["resource"], "")
        for bad_record in ctrl["bad_records"]:
            with pytest.raises(exc_cls) as exc_info:
                filters_mod.filter_records(ctrl["resource"], [bad_record], empty_state)
            assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "build_filter_view_denied_variants":
        expected = ctrl["expected"]
        for variant in ctrl["variants"]:
            view = filters_mod.build_filter_view(
                resource=ctrl["resource"],
                query_or_params=ctrl["query"],
                records=ST01_CASES_DATA["datasets"][ctrl["resource"]],
                current_tenant_id=tenant_a,
                membership=variant["membership"],
                scopes=set(variant["scopes"]),
            )
            assert view["access"]["status"] == expected["expected_access"], variant["id"]
            assert view["access"]["code"] == variant["expected_denial_code"], variant["id"]
            assert view["boundary"]["status"] == expected["expected_boundary"], variant["id"]
            assert (
                view["boundary"]["announcement"]["aria_live"]
                == expected["expected_politeness"]
            ), variant["id"]
            assert view["boundary"]["aria_busy"] is expected["expected_aria_busy"], variant["id"]
            assert view["items"] == expected["expected_items"], variant["id"]
            assert view["chips"] == expected["expected_chips"], variant["id"]
            assert view["filters"] == expected["expected_filters"], variant["id"]
            assert (
                view["available_filters"] == expected["expected_available_filters"]
            ), variant["id"]

    elif op == "controller_swap_tenant_revoked":
        session = filters_mod.FilterSessionController(
            resource=ctrl["resource"],
            tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes={"tenant:read"},
        )
        session.apply_filters(ctrl["initial_query"])
        session.set_cursor("synthetic-cursor-before-revoked-swap")
        swap_out = session.swap_tenant(
            ST01_CASES_DATA["tenants"][ctrl["target_tenant"]],
            membership={
                "status": ctrl["target_membership_status"],
                "tenant_id": tenant_b,
            },
        )
        assert session.cursor is ctrl["expected"]["cursor_after_swap"]
        assert swap_out.access.allowed is ctrl["expected"]["allowed"]
        assert swap_out.access.code == ctrl["expected"]["code"]
        assert list(swap_out.chips) == ctrl["expected"]["chips"]

    elif op == "controller_error_paths":
        session = filters_mod.FilterSessionController(
            resource=ctrl["resource"],
            tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes={"tenant:read"},
        )
        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            session.navigate_back()
        assert exc_info.value.code == ctrl["expected"]["no_previous_history_code"]

        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            session.navigate_forward()
        assert exc_info.value.code == ctrl["expected"]["no_forward_history_code"]

        session.apply_filters(ctrl["initial_query"])
        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            session.remove_chip(ctrl["unknown_chip_id"])
        assert exc_info.value.code == ctrl["expected"]["unknown_chip_code"]

    elif op == "resource_mismatch_and_error_catalog":
        mismatched_state = filters_mod.parse_resource_filters(
            ctrl["state_resource"], ""
        )
        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            filters_mod.filter_records(
                ctrl["resource"],
                ST01_CASES_DATA["datasets"][ctrl["resource"]],
                mismatched_state,
            )
        assert exc_info.value.code == ctrl["expected"]["resource_mismatch_code"]

        with pytest.raises(filters_mod.ResourceFilterSecurityError) as exc_info:
            filters_mod._error_for(500, "UAD_NONEXISTENT_CODE")
        assert exc_info.value.code == ctrl["expected"]["unknown_error_code"]

        with pytest.raises(filters_mod.ResourceFilterSecurityError) as exc_info:
            filters_mod._error_for(200, "UAD_DEPENDENCY_UNAVAILABLE")
        assert exc_info.value.code == ctrl["expected"]["ambiguous_error_mapping"]

    else:
        raise AssertionError(f"Unhandled negative control operation: {op}")


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["rejection_cases"],
    ids=[c["id"] for c in PARENT_FIXTURE_DATA["rejection_cases"]],
)
def test_parent_t01_rejection_cases(case: dict[str, Any]) -> None:
    with pytest.raises(filters_mod.ResourceFilterContractError) as exc_info:
        filters_mod.parse_resource_filters(case["resource"], case["input_query"])
    assert exc_info.value.code == case["expected_error"]
    assert PARENT_FIXTURE_DATA["tenants"]["tenant_a"] not in exc_info.value.message
    assert "aa:bb:cc:dd:ee:ff" not in exc_info.value.message


def test_negative_control_supplemental_boundary_and_validation_edges() -> None:
    # Exact boundaries for slug (64 chars passes, 65 fails invalid_value) and
    # MAX_FILTER_VALUE_LENGTH (129 fails filter_value_too_long).
    max_val_ok = filters_mod.parse_resource_filters(
        "inventory_devices", {"vendor": "z" * 64}
    )
    assert max_val_ok.active_count == 1
    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        filters_mod.parse_resource_filters("inventory_devices", {"vendor": "z" * 65})
    assert exc_info.value.code == "invalid_value"
    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        filters_mod.parse_resource_filters("inventory_devices", {"vendor": "z" * 129})
    assert exc_info.value.code == "filter_value_too_long"

    # URL type, URL length, and query type errors.
    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        filters_mod.parse_resource_url(123)  # type: ignore[arg-type]
    assert exc_info.value.code == "invalid_url"

    overlong_url = "/inventory/devices?" + ("a" * (filters_mod.MAX_QUERY_STRING_LENGTH + 129))
    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        filters_mod.parse_resource_url(overlong_url)
    assert exc_info.value.code == "url_too_long"

    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        filters_mod.parse_resource_filters("inventory_devices", ["invalid"])  # type: ignore[arg-type]
    assert exc_info.value.code == "invalid_query_state"

    # Invalid calendar instant & pre-epoch UTC timestamp fail closed.
    for bad_ts in ("2026-02-30T00:00:00Z", "1969-12-31T23:59:59Z"):
        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            filters_mod.normalize_utc_timestamp(bad_ts)
        assert exc_info.value.code == "malformed_range"

    # Invalid record type, membership status, and tenant ID fail closed.
    empty_state = filters_mod.parse_resource_filters("inventory_devices", "")
    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        filters_mod.filter_records(
            "inventory_devices",
            ["not-a-dict"],  # type: ignore[list-item]
            empty_state,
            active_tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
        )
    assert exc_info.value.code == "invalid_record"

    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        filters_mod.evaluate_resource_access(
            "inventory_devices",
            current_tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
            membership={"status": "suspended", "tenant_id": ST01_CASES_DATA["tenants"]["tenant_a"]},
            scopes={"tenant:read"},
        )
    assert exc_info.value.code == "invalid_membership"

    with pytest.raises(filters_mod.ResourceFilterSecurityError) as exc_info:
        filters_mod.evaluate_resource_access(
            "inventory_devices",
            current_tenant_id="not-a-valid-uuid",
            membership={"status": "active", "tenant_id": "not-a-valid-uuid"},
            scopes={"tenant:read"},
        )
    assert exc_info.value.code == "tenant_context_invalid"

    # Mismatched default_filters resource in controller fails closed.
    wrong_default = filters_mod.parse_resource_filters("catalog_hardware", "")
    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        filters_mod.FilterSessionController(
            resource="inventory_devices",
            tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
            membership={"status": "active", "tenant_id": ST01_CASES_DATA["tenants"]["tenant_a"]},
            scopes={"tenant:read"},
            default_filters=wrong_default,
        )
    assert exc_info.value.code == "resource_mismatch"

    # Uncatalogued HTTP status fallback does not leak server detail.
    fallback = filters_mod._error_for(418, None)
    assert fallback == {
        "code": None,
        "http_status": 418,
        "message": "The request could not be completed.",
        "retryable": False,
    }


# --- 5. Scoped verification report, unexercised capabilities & no-mutation ---


def test_scoped_verification_report_unexercised_capabilities_and_no_mutations() -> None:
    watched_files = (
        MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_CONTRACT_TEST_PATH,
        API_FILTERS_PATH,
        CONTRACT_DOC_PATH,
        PLATFORM_MATRIX_PATH,
    )
    before_digests = {path: _sha256_file(path) for path in watched_files}

    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["contract"] == "e15-14-query-filters"
    assert report["contract_version"] == "1.0.0"
    assert report["expected_exit_code"] == 0
    assert report["overall_disposition"] == "observed_pass"
    assert report["disposition_vocabulary"] == ["observed_pass", "not_run", "not_supported", "unknown"]
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["live_browser_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert all(report["assertions_summary"].values())
    assert report["exercised"] == {
        "st01_empty_filter_cases": 5,
        "st01_roundtrip_cases": 8,
        "st01_reset_and_navigation_cases": 7,
        "st01_boundary_cases": 7,
        "st01_negative_controls": 30,
        "parent_t01_roundtrip_cases": 7,
        "parent_t01_rejection_cases": 20,
        "parent_t01_boundary_cases": 9,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert len({item["capability_id"] for item in unexercised}) == len(unexercised)
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["disposition"] in {"not_run", "not_supported", "unknown"}
        assert item["verified_offline"] is False
        assert item["capability"]
        assert item["reason"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"].lower() in evidence_path.read_text(
            encoding="utf-8"
        ).lower(), item["capability_id"]

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    assert "not-yet-verified" in matrix["statuses"]
    assert all(entry["status"] == "not-yet-verified" for entry in matrix["platforms"])

    # Confirm zero mutations to docs, fixtures, parent modules, or platform matrix.
    after_digests = {path: _sha256_file(path) for path in watched_files}
    assert after_digests == before_digests
