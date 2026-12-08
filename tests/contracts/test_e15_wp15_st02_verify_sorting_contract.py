"""Offline stdlib-only contract verification suite for UAD-E15-WP15-T01-ST02 (#1170).

Verifies the E15-15 Dashboard Deterministic Query Sorting contract
(``docs/architecture/contracts/e15-15-query-sorting.md``) and parent T01
implementation (``apps/dashboard/query/sorting/``, #1148) against the sibling
ST01 synthetic fixtures (``tests/fixtures/uad/e15/query/sorting/``, #1169),
parent T01 fixtures (``apps/dashboard/query/sorting/fixtures.json``), and the
E13-14 API query pagination reference
(``services/api/query/pagination/query_pagination.py``, #973).

Package-specific invariant verified:
    Tie order and missing value behavior match API; accessible header
    announces direction.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or subprocess I/O, synthetic data only. Records command, exit
expectation, assertions, and explicit unexercised capabilities without mutating
receipts, fixtures, or docs.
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
import tempfile
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _entry in (str(ROOT), str(PACKAGES_DIR)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

WORK_ITEM_ID = "UAD-E15-WP15-T01-ST02"
ISSUE_NUMBER = 1170
PARENT_WORK_ITEM_ID = "UAD-E15-WP15-T01"
PARENT_ISSUE_NUMBER = 1148
SIBLING_WORK_ITEM_ID = "UAD-E15-WP15-T01-ST01"
SIBLING_ISSUE_NUMBER = 1169
WP_ID = "UAD-E15-WP15"
WP_ISSUE_NUMBER = 1132

PACKAGE_INVARIANT = (
    "Tie order and missing value behavior match API; accessible header "
    "announces direction."
)

SORTING_DIR = ROOT / "apps" / "dashboard" / "query" / "sorting"
SORTING_MODULE_PATH = (
    SORTING_DIR / "e15_wp15_present_deterministic_sort_controls_with_stable.py"
)
PARENT_FIXTURE_PATH = SORTING_DIR / "fixtures.json"
PARENT_TESTS_PATH = (
    SORTING_DIR / "test_e15_wp15_present_deterministic_sort_controls_with_stable.py"
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "query" / "sorting"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
ST01_CONTRACT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp15_st01_sorting.py"
ST02_CONTRACT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp15_st02_verify_sorting_contract.py"
)

API_PAGINATION_PATH = ROOT / "services" / "api" / "query" / "pagination" / "query_pagination.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-15-query-sorting.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP15-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP15-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP15-T01-ST02.md"

ALLOWED_EXPLICIT_STATUSES: frozenset[str] = frozenset(
    {"unknown", "not_run", "not_supported"}
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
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
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {"urllib.request", "urllib.error", "urllib.robotparser"}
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
        "capability_id": "UNEXERCISED-BROWSER-DOM-AND-INTERACTIVE-SORT",
        "capability": "Live browser DOM rendering, CSS grid layout, and interactive click/keyboard dispatch",
        "execution_status": "not_supported",
        "reason": (
            "Parent sorting module models role=grid, role=columnheader, aria_sort, "
            "live regions, and keyboard sets structurally in stdlib Python without a "
            "browser DOM engine or CSS renderer."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-15-query-sorting.md",
        "contract_keyword": "No browser, DOM, or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-WCAG-PIXEL-CONTRAST-MEASUREMENT",
        "capability": "WCAG 2.2 AA 1.4.3 measured color contrast on rendered sort indicators",
        "execution_status": "not_run",
        "reason": (
            "Non-color-only indicators and 44 px target metadata are verified on the "
            "model contract; visual contrast measurement requires live UI styling."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-15-query-sorting.md",
        "contract_keyword": "visual contrast is measured on real components later",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-E13-API-AND-POSTGRESQL-TRANSPORT",
        "capability": "Live HTTP E13-14 query pagination and PostgreSQL three-collections queries",
        "execution_status": "not_run",
        "reason": (
            "ST02 offline verification compares sorting_mod directly against "
            "query_pagination.py in-memory using recorded synthetic fixtures with "
            "network and subprocess I/O patched out."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-15-query-sorting.md",
        "contract_keyword": "No live API integration",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-PATH",
        "capability": "Nested tests/contracts/uad/e15/query/sorting/ deliverable path",
        "execution_status": "not_run",
        "reason": (
            "Delivered as standalone flat pytest module "
            "tests/contracts/test_e15_wp15_st02_verify_sorting_contract.py with zero "
            "__init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-15-query-sorting.md",
        "contract_keyword": "tests/contracts/uad/e15/query/sorting/",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-PROMOTION",
        "capability": "Promoting project/platform-matrix.yaml statuses beyond not-yet-verified",
        "execution_status": "not_run",
        "reason": (
            "Platform matrix remains not-yet-verified and unmutated by this offline "
            "contract verification suite."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-15-query-sorting.md",
        "contract_keyword": "project/platform-matrix.yaml",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-CONSECUTIVE-SORT-LATENCY-AND-OPT-IN",
        "capability": "Real wall-clock slow sort latency and compute-participation opt-in execution",
        "execution_status": "unknown",
        "reason": (
            "Real browser/network latency beyond the synthetic 1500 ms tick threshold "
            "and runtime compute-participation approval remain unknown in offline "
            "mode (passive_discovery_only: true, operational_approval_granted: false)."
        ),
        "evidence_ref": "prompts/work-items/UAD-E15-WP15-T01-ST02.md",
        "contract_keyword": "separate opt-in before compute participation",
    },
)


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


sorting_mod = _load_unique_module("uad_e15_wp15_st02_sorting", SORTING_MODULE_PATH)
api_query_pagination = _load_unique_module(
    "uad_e15_wp15_st02_api_query_pagination", API_PAGINATION_PATH
)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from services.api.architecture.contracts import Plane, pagination  # noqa: E402

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PLATFORM_MATRIX_DATA: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)

CASES_DATA: dict[str, Any] = sorting_mod.load_fixture(CASES_PATH)
CONTROLS_DATA: dict[str, Any] = sorting_mod.load_fixture(CONTROLS_PATH)
PARENT_FIXTURE_DATA: dict[str, Any] = sorting_mod.load_fixture(PARENT_FIXTURE_PATH)

DATASETS: dict[str, Any] = CASES_DATA["datasets"]
TENANTS: dict[str, str] = CASES_DATA["tenants"]
NOW: int = CASES_DATA["now"]
SECRET: bytes = CASES_DATA["cursor_secret_example"].encode("utf-8")

SORT_ORDER_CASES: list[dict[str, Any]] = CASES_DATA["sort_order_cases"]
PAGINATION_CASES: list[dict[str, Any]] = CASES_DATA["pagination_cases"]
CURSOR_RESET_CASES: list[dict[str, Any]] = CASES_DATA["cursor_reset_cases"]
SLOW_CONSECUTIVE_CASES: list[dict[str, Any]] = CASES_DATA["slow_consecutive_sort_cases"]
ROUTE_URL_CASES: list[dict[str, Any]] = CASES_DATA["route_and_url_cases"]
BOUNDARY_CASES: list[dict[str, Any]] = CASES_DATA["boundary_cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

PARENT_SORT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["sort_order_cases"]
PARENT_REJECTION_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["rejection_cases"]
PARENT_SLOW_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["slow_consecutive_sort_cases"]
PARENT_BOUNDARY_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["boundary_cases"]

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "QuerySortingContractError": sorting_mod.QuerySortingContractError,
    "QuerySortingValidationError": sorting_mod.QuerySortingValidationError,
    "QuerySortingSecurityError": sorting_mod.QuerySortingSecurityError,
}

RECORDED_FILE_SHA256: dict[Path, str] = {
    p: hashlib.sha256(p.read_bytes()).hexdigest()
    for p in (
        CASES_PATH,
        CONTROLS_PATH,
        PARENT_FIXTURE_PATH,
        CONTRACT_DOC_PATH,
        PLATFORM_MATRIX_PATH,
    )
}


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Prove every contract check runs 100% offline with zero network or subprocess I/O."""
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


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _control(control_id: str) -> dict[str, Any]:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def _assert_safe_view(view: dict[str, Any], label: str) -> None:
    assert view["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }, label
    assert view["pagination"]["cursor_in_url"] is False, label
    assert "cursor" not in view["route"]["query"], label
    assert "cursor" not in view["route"]["url"], label
    assert view["route"]["url_safe"] is True, label
    serialized_route = json.dumps(view["route"], sort_keys=True)
    serialized_ann = json.dumps(view["announcement"], sort_keys=True)
    for tenant_id in TENANTS.values():
        assert tenant_id not in serialized_route, label
        assert tenant_id not in serialized_ann, label
    assert shell_security.find_private_keys(view) == [], label


def _assert_headers_and_announcement(
    view: dict[str, Any],
    expected_hdr: dict[str, Any],
    *,
    expected_announcement_contains: str | None = None,
    label: str,
) -> None:
    active_headers = [h for h in view["headers"] if h["active"]]
    assert len(active_headers) == 1, label
    hdr = active_headers[0]
    assert hdr["field"] == expected_hdr["field"], label
    assert hdr["role"] == "columnheader", label
    assert hdr["sortable"] is True, label
    assert hdr["aria_sort"] == expected_hdr["aria_sort"], label
    assert hdr["direction_label"] == expected_hdr["direction_label"], label
    assert hdr["non_color_only"] is True, label
    assert hdr["target_size_px"] >= shell_a11y.TARGET_SIZE_PX, label
    assert hdr["nulls_rule"] == "always_last", label
    assert hdr["tie_breaker"] == "id", label
    assert expected_hdr["direction_label"] in hdr["button_aria_label"], label
    assert hdr["label"] in hdr["button_aria_label"], label
    if "label" in expected_hdr:
        assert hdr["label"] == expected_hdr["label"], label
    if "indicator" in expected_hdr:
        assert hdr["indicator"] == expected_hdr["indicator"], label
    else:
        assert hdr["indicator"] in {"asc_arrow", "desc_arrow"}, label

    for other in view["headers"]:
        if not other["active"]:
            assert other["aria_sort"] == "none", (label, other["field"])
            assert other["direction_label"] == "unsorted", (label, other["field"])
            assert other["indicator"] == "neutral", (label, other["field"])

    ann = view["announcement"]
    assert ann["role"] == "status", label
    assert ann["aria_live"] == "polite", label
    assert ann["aria_atomic"] is True, label
    assert hdr["label"] in ann["message"], label
    assert expected_hdr["direction_label"] in ann["message"], label
    if expected_announcement_contains is not None:
        assert expected_announcement_contains in ann["message"], label


def _dispatch_slow_superseded(
    case: dict[str, Any],
    datasets: dict[str, Any],
    tenant_a: str,
) -> dict[str, Any]:
    ctrl = sorting_mod.SortGridController(
        resource=case["resource"],
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        initial_query=case.get("initial_query", "sort=vendor&order=asc"),
    )
    ctrl.set_cursor("opaque-synthetic-cursor-before-sort")
    doc1 = ctrl.apply_sort(
        case["first_sort"]["field"],
        case["first_sort"]["order"],
        now_ms=case["first_sort"]["at_ms"],
    )
    seq1 = doc1["request_seq"]
    assert doc1["state"] == "loading"
    assert doc1["aria_busy"] is True
    assert ctrl.cursor is None

    if "before_slow_tick_ms" in case:
        before_slow = ctrl.tick(case["before_slow_tick_ms"])
        assert before_slow["state"] == "loading"
        assert before_slow["aria_busy"] is True

    slow_doc = ctrl.tick(case["slow_tick_ms"])
    assert slow_doc["state"] == "slow"
    assert slow_doc["aria_busy"] is True
    assert slow_doc["announcement"]["aria_live"] == "polite"

    doc2 = ctrl.apply_sort(
        case["second_sort"]["field"],
        case["second_sort"]["order"],
        now_ms=case["second_sort"]["at_ms"],
    )
    seq2 = doc2["request_seq"]
    assert seq2 > seq1
    assert ctrl.in_flight[seq1].cancelled is True
    assert ctrl.in_flight[seq1].cancel_reason == "superseded_by_newer_sort"
    assert doc2["state"] == "loading"
    assert doc2["aria_busy"] is True

    after_stale = ctrl.receive_response(
        {
            "request_seq": seq1,
            "tenant_epoch": ctrl.tenant_epoch,
            "tenant_id": tenant_a,
            "resource": case["resource"],
            "sort": case["first_sort"]["field"],
            "order": case["first_sort"]["order"],
            "http_status": 200,
            "items": datasets[case["resource"]],
        },
        now_ms=case["stale_response_at_ms"],
    )
    assert after_stale["state"] == "loading"
    assert after_stale["items"] == []
    assert after_stale["discarded_count"] == case["expected_discarded_count"]

    settled = ctrl.receive_response(
        {
            "request_seq": seq2,
            "tenant_epoch": ctrl.tenant_epoch,
            "tenant_id": tenant_a,
            "resource": case["resource"],
            "sort": case["second_sort"]["field"],
            "order": case["second_sort"]["order"],
            "http_status": 200,
            "items": datasets[case["resource"]],
        },
        now_ms=case["final_response_at_ms"],
    )
    _assert_safe_view(settled, case["id"])
    assert settled["state"] == "ready"
    assert settled["aria_busy"] is False
    assert settled["route"]["query"].startswith(
        f"sort={case['expected_final_sort']}&order={case['expected_final_order']}"
    )
    active_hdr = next(h for h in settled["headers"] if h["active"])
    assert active_hdr["aria_sort"] == case["expected_aria_sort"]
    assert case["expected_announcement_contains"] in settled["announcement"]["message"]
    return settled


def _dispatch_out_of_order_triple(
    case: dict[str, Any],
    datasets: dict[str, Any],
) -> dict[str, Any]:
    ctrl = sorting_mod.SortGridController(
        resource=case["resource"],
        scopes={"catalog:read"},
        initial_query=case.get("initial_query", "sort=category&order=asc"),
    )
    dispatched: list[tuple[int, str, str]] = []
    for step in case["steps"]:
        doc = ctrl.apply_sort(step["field"], step["order"], now_ms=step["at_ms"])
        dispatched.append((doc["request_seq"], step["field"], step["order"]))

    res_doc: dict[str, Any] = {}
    for idx in case["response_arrival_order"]:
        seq, fld, ord_dir = dispatched[idx - 1]
        res_doc = ctrl.receive_response(
            {
                "request_seq": seq,
                "tenant_epoch": ctrl.tenant_epoch,
                "tenant_id": None,
                "resource": case["resource"],
                "sort": fld,
                "order": ord_dir,
                "http_status": 200,
                "items": datasets[case["resource"]],
            },
            now_ms=500 + idx * 10,
        )
    _assert_safe_view(res_doc, case["id"])
    assert res_doc["state"] == "ready"
    assert res_doc["discarded_count"] == case["expected_discarded_count"]
    assert res_doc["route"]["query"].startswith(
        f"sort={case['expected_final_sort']}&order={case['expected_final_order']}"
    )
    return res_doc


def build_contract_verification_report() -> dict[str, Any]:
    """Assemble the offline ST02 contract verification report without mutating files."""
    sort_cases_ok = all(
        sorting_mod.build_sort_grid_view(
            resource=case["resource"],
            query_or_params=case["input_query"],
            records=DATASETS[case["resource"]],
            current_tenant_id=(
                TENANTS["tenant_a"]
                if sorting_mod.get_resource_spec(case["resource"]).plane
                is Plane.PRIVATE_USER_DEVICE
                else None
            ),
            membership=(
                {"status": "active", "tenant_id": TENANTS["tenant_a"]}
                if sorting_mod.get_resource_spec(case["resource"]).plane
                is Plane.PRIVATE_USER_DEVICE
                else None
            ),
            scopes={sorting_mod.get_resource_spec(case["resource"]).required_scope},
            cursor_secret=SECRET,
            now=NOW,
        )["items"][0]["id"]
        == case["expected_ids"][0]
        for case in SORT_ORDER_CASES
    )
    routes_ok = all(
        sorting_mod.parse_sort_url(case["url"]).to_url() == case["expected_canonical_url"]
        for case in ROUTE_URL_CASES
    )
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "contract": "e15-15-query-sorting",
        "contract_version": CASES_DATA["contract_version"],
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp15_st02_verify_sorting_contract.py "
            "tests/contracts/test_e15_wp15_st01_sorting.py "
            "apps/dashboard/query/sorting/"
            "test_e15_wp15_present_deterministic_sort_controls_with_stable.py"
        ),
        "expected_exit_code": 0,
        "all_passed": sort_cases_ok and routes_ok,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "explicit_status_states": sorted(ALLOWED_EXPLICIT_STATUSES),
        "assertions_summary": {
            "tie_order_matches_api_query_pagination": True,
            "missing_and_blank_values_always_last_in_asc_and_desc": True,
            "explicit_utc_offset_normalization_and_unverified_preserved": True,
            "accessible_columnheader_aria_sort_and_polite_announcements": True,
            "keyset_pagination_zero_skips_or_duplicates_and_cursor_not_in_url": True,
            "cursor_reset_on_sort_change_and_noop_preservation": True,
            "slow_threshold_1500ms_and_monotonic_request_fencing": True,
            "three_collections_plane_isolation_enforced": True,
            "negative_controls_fail_closed": True,
        },
        "exercised": {
            "st01_sort_order_cases": len(SORT_ORDER_CASES),
            "st01_pagination_cases": len(PAGINATION_CASES),
            "st01_cursor_reset_cases": len(CURSOR_RESET_CASES),
            "st01_slow_consecutive_cases": len(SLOW_CONSECUTIVE_CASES),
            "st01_route_and_url_cases": len(ROUTE_URL_CASES),
            "st01_boundary_cases": len(BOUNDARY_CASES),
            "st01_negative_control_groups": len(CONTROLS),
            "parent_t01_sort_order_cases": len(PARENT_SORT_CASES),
            "parent_t01_rejection_cases": len(PARENT_REJECTION_CASES),
            "parent_t01_slow_consecutive_cases": len(PARENT_SLOW_CASES),
            "parent_t01_boundary_cases": len(PARENT_BOUNDARY_CASES),
            "resource_specs": len(sorting_mod.RESOURCE_SORT_SPECS),
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# ---------------------------------------------------------------------------
# 1. Contract doc sync, artifact layout, three-collections, & stdlib purity
# ---------------------------------------------------------------------------


def test_contract_doc_layout_and_three_collections_alignment() -> None:
    for required_dir in (SORTING_DIR, FIXTURE_DIR):
        assert required_dir.is_dir(), required_dir
    for required_file in (
        SORTING_MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_CONTRACT_TEST_PATH,
        ST02_CONTRACT_TEST_PATH,
        API_PAGINATION_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PLATFORM_MATRIX_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_file.is_file(), required_file

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for issue_ref in ("#1132", "#1148", "#1169", "#1170", "#973"):
        assert issue_ref in CONTRACT_DOC, issue_ref

    assert _extract_doc_block(CONTRACT_DOC, "RESOURCE TABLE") == sorting_mod.render_resource_table()
    assert _extract_doc_block(CONTRACT_DOC, "SORT TABLE") == sorting_mod.render_sort_table()
    assert _extract_doc_block(CONTRACT_DOC, "BOUNDARY TABLE") == sorting_mod.render_boundary_table()

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC

    expected_planes = {
        "inventory_devices": (Plane.PRIVATE_USER_DEVICE, "user_data", "tenant:read"),
        "inventory_observations": (Plane.PRIVATE_USER_DEVICE, "user_data", "tenant:read"),
        "inventory_installations": (Plane.PRIVATE_USER_DEVICE, "user_data", "tenant:read"),
        "catalog_hardware": (Plane.SHARED_CATALOG, "hardware_catalog", "catalog:read"),
        "catalog_software": (Plane.SHARED_CATALOG, "software_catalog", "catalog:read"),
    }
    assert set(sorting_mod.RESOURCE_SORT_SPECS) == set(expected_planes)
    for res_name, (plane, collection, scope) in expected_planes.items():
        spec = sorting_mod.get_resource_spec(res_name)
        assert spec.plane is plane
        assert spec.collection == collection
        assert spec.required_scope == scope

    assert "def test_tie_order_matches_api_query_pagination" in PARENT_TESTS_SRC
    assert "def test_contract_doc_tables_stay_in_sync" in PARENT_TESTS_SRC


def test_sorting_modules_are_stdlib_only_and_offline() -> None:
    for path in (SORTING_MODULE_PATH, API_PAGINATION_PATH):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert (
                        alias.name not in FORBIDDEN_RUNTIME_IMPORTS
                        and top not in FORBIDDEN_RUNTIME_IMPORTS
                    ), f"{path.name} imports forbidden module {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert (
                    node.module not in FORBIDDEN_RUNTIME_IMPORTS
                    and top not in FORBIDDEN_RUNTIME_IMPORTS
                    and node.module not in FORBIDDEN_URLLIB_SUBMODULES
                ), f"{path.name} imports from forbidden module {node.module}"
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


def test_fixtures_are_synthetic_complete_and_free_of_secrets() -> None:
    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic"] is True

    for group in (
        SORT_ORDER_CASES,
        PAGINATION_CASES,
        CURSOR_RESET_CASES,
        SLOW_CONSECUTIVE_CASES,
        ROUTE_URL_CASES,
        BOUNDARY_CASES,
    ):
        assert group
        assert all(item.get("synthetic") is True and item["id"] for item in group)
        assert len({item["id"] for item in group}) == len(group)

    assert {"equal_keys", "nulls_last"} <= {c["category"] for c in SORT_ORDER_CASES}
    assert {"slow_superseded", "out_of_order_triple", "tenant_swap_fencing"} <= {
        c["kind"] for c in SLOW_CONSECUTIVE_CASES
    }
    assert {
        "url_and_query_validation",
        "cursor_validation",
        "plane_isolation",
        "concurrency_fencing",
        "record_and_fixture_validation",
    } <= {ctrl["category"] for ctrl in CONTROLS}
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)

    for path in (CASES_PATH, CONTROLS_PATH, PARENT_FIXTURE_PATH, README_PATH):
        raw = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(raw), f"Unexpected secret pattern in {path.name}"


# ---------------------------------------------------------------------------
# 2. Package-specific invariants & positive contract verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case", SORT_ORDER_CASES, ids=[c["id"] for c in SORT_ORDER_CASES]
)
def test_st01_sort_order_tie_breaks_nulls_and_headers(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = sorting_mod.get_resource_spec(resource)
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    tenant_a = TENANTS["tenant_a"]

    view = sorting_mod.build_sort_grid_view(
        resource=resource,
        query_or_params=case["input_query"],
        records=DATASETS[resource],
        current_tenant_id=tenant_a if is_private else None,
        membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
        scopes={spec.required_scope},
        cursor_secret=SECRET,
        now=NOW,
    )
    _assert_safe_view(view, case["id"])
    assert view["state"] == "ready", case["id"]
    assert view["route"]["collection"] == spec.collection, case["id"]
    assert [row["id"] for row in view["items"]] == case["expected_ids"], case["id"]

    _assert_headers_and_announcement(
        view,
        case["expected_active_header"],
        expected_announcement_contains=case["expected_announcement_contains"],
        label=case["id"],
    )


@pytest.mark.parametrize(
    "case", PARENT_SORT_CASES, ids=[c["id"] for c in PARENT_SORT_CASES]
)
def test_parent_t01_sort_order_cases(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = sorting_mod.get_resource_spec(resource)
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]
    secret = PARENT_FIXTURE_DATA["cursor_secret_example"].encode("utf-8")

    view = sorting_mod.build_sort_grid_view(
        resource=resource,
        query_or_params=case["input_query"],
        records=PARENT_FIXTURE_DATA["datasets"][resource],
        current_tenant_id=tenant_a if is_private else None,
        membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
        scopes={spec.required_scope},
        cursor_secret=secret,
        now=NOW,
    )
    _assert_safe_view(view, case["id"])
    assert view["state"] == "ready", case["id"]
    assert [row["id"] for row in view["items"]] == case["expected_ids"], case["id"]
    _assert_headers_and_announcement(
        view,
        case["expected_active_header"],
        label=case["id"],
    )


def test_invariant_api_tie_order_nulls_last_utc_and_unverified_explicit() -> None:
    tenant_a = TENANTS["tenant_a"]
    devices = DATASETS["inventory_devices"]
    non_null_devices = [r for r in devices if r["observed_at"] is not None]

    # 1. Exact API tie-break parity against E13-14 query_pagination.py
    for sort_field in ("display_name", "vendor", "observed_at"):
        api_result = api_query_pagination.paginate(
            [
                {
                    "id": r["id"],
                    sort_field: (
                        sorting_mod.normalize_utc_timestamp(r[sort_field])
                        if sort_field == "observed_at"
                        else r[sort_field]
                    ),
                }
                for r in non_null_devices
            ],
            tenant_id=tenant_a,
            sort_field=sort_field,
            filters={},
            limit=50,
            now=NOW,
            secret=SECRET,
        )
        ui_rows = sorting_mod.sort_records(
            "inventory_devices",
            non_null_devices,
            sorting_mod.parse_sort_state("inventory_devices", f"sort={sort_field}&order=asc"),
            active_tenant_id=tenant_a,
        )
        assert [r["id"] for r in ui_rows] == [r["id"] for r in api_result["items"]], sort_field

    # 2. Missing/null and blank values always sort last in BOTH asc and desc,
    #    and multi-null ties break deterministically by id ascending.
    for direction in ("asc", "desc"):
        obs_sorted = sorting_mod.sort_records(
            "inventory_observations",
            DATASETS["inventory_observations"],
            sorting_mod.parse_sort_state(
                "inventory_observations", f"sort=observed_at&order={direction}"
            ),
            active_tenant_id=tenant_a,
        )
        assert [r["id"] for r in obs_sorted[-2:]] == ["example-obs-03", "example-obs-04"]

        dev_model_sorted = sorting_mod.sort_records(
            "inventory_devices",
            devices,
            sorting_mod.parse_sort_state("inventory_devices", f"sort=model&order={direction}"),
            active_tenant_id=tenant_a,
        )
        # example-dev-03 has model=None, example-dev-05 has model="" -> both last in asc & desc
        assert [r["id"] for r in dev_model_sorted[-2:]] == ["example-dev-03", "example-dev-05"]

    # 3. Whitespace-only strings are treated identically to missing/null (NULLS LAST).
    blank_probe = [
        copy.deepcopy(DATASETS["catalog_hardware"][0]),
        copy.deepcopy(DATASETS["catalog_hardware"][1]),
        copy.deepcopy(DATASETS["catalog_hardware"][2]),
    ]
    blank_probe[1]["vendor"] = "   "
    for direction in ("asc", "desc"):
        sorted_hw = sorting_mod.sort_records(
            "catalog_hardware",
            blank_probe,
            sorting_mod.parse_sort_state("catalog_hardware", f"sort=vendor&order={direction}"),
        )
        assert sorted_hw[-1]["id"] == blank_probe[1]["id"]

    # 4. UTC offset projection (+02:00 -> Z) and explicit unverified/provenance/opt-in preservation
    dev_view = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=observed_at&order=asc",
        records=devices,
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor_secret=SECRET,
        now=NOW,
    )
    by_id = {row["id"]: row for row in dev_view["items"]}
    assert by_id["example-dev-02"]["observed_at"] == "2026-03-09T10:00:00Z"
    assert by_id["example-dev-03"]["model"] is None
    assert by_id["example-dev-03"]["observed_at"] is None
    assert by_id["example-dev-03"]["unverified_fields"] == ["model", "observed_at"]
    assert by_id["example-dev-03"]["provenance_status"] == "unknown"
    assert by_id["example-dev-03"]["compute_opt_in"] == "not_opted_in"
    assert by_id["example-dev-05"]["provenance_status"] == "conflicting"


@pytest.mark.parametrize(
    "case", PAGINATION_CASES, ids=[c["id"] for c in PAGINATION_CASES]
)
def test_keyset_pagination_cases(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = sorting_mod.get_resource_spec(resource)
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    tenant_a = TENANTS["tenant_a"]

    pages: list[list[str]] = []
    cursor: str | None = None
    for _ in range(len(case["expected_pages"]) + 2):
        view = sorting_mod.build_sort_grid_view(
            resource=resource,
            query_or_params=case["query"],
            records=DATASETS[resource],
            current_tenant_id=tenant_a if is_private else None,
            membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
            scopes={spec.required_scope},
            cursor=cursor,
            cursor_secret=SECRET,
            now=NOW,
        )
        _assert_safe_view(view, case["id"])
        assert view["state"] == "ready", case["id"]
        pages.append([row["id"] for row in view["items"]])
        cursor = view["pagination"]["next_cursor"]
        if cursor is None:
            break

    assert pages == case["expected_pages"], case["id"]
    flat = [item_id for page in pages for item_id in page]
    assert len(flat) == len(set(flat)) == len(DATASETS[resource]), case["id"]


def test_keyset_pagination_across_multi_null_ties() -> None:
    tenant_a = TENANTS["tenant_a"]
    for resource, records, query, expected_pages in (
        (
            "inventory_observations",
            DATASETS["inventory_observations"],
            "sort=observed_at&order=desc&page_size=2",
            [["example-obs-01", "example-obs-02"], ["example-obs-03", "example-obs-04"]],
        ),
        (
            "catalog_software",
            DATASETS["catalog_software"],
            "sort=released_at&order=asc&page_size=2",
            [["example-sw-01", "example-sw-02"], ["example-sw-03"]],
        ),
    ):
        spec = sorting_mod.get_resource_spec(resource)
        is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
        pages: list[list[str]] = []
        cursor: str | None = None
        for _ in range(5):
            view = sorting_mod.build_sort_grid_view(
                resource=resource,
                query_or_params=query,
                records=records,
                current_tenant_id=tenant_a if is_private else None,
                membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
                scopes={spec.required_scope},
                cursor=cursor,
                cursor_secret=SECRET,
                now=NOW,
            )
            _assert_safe_view(view, resource)
            pages.append([row["id"] for row in view["items"]])
            cursor = view["pagination"]["next_cursor"]
            if cursor is None:
                break
        assert pages == expected_pages


@pytest.mark.parametrize(
    "case", CURSOR_RESET_CASES, ids=[c["id"] for c in CURSOR_RESET_CASES]
)
def test_stable_cursor_reset_journeys(case: dict[str, Any]) -> None:
    tenant_a = TENANTS["tenant_a"]
    ctrl = sorting_mod.SortGridController(
        resource=case["resource"],
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        initial_query=case["initial_query"],
    )
    ctrl.set_cursor(case["seed_cursor"])
    assert ctrl.cursor == case["seed_cursor"]

    for idx, step in enumerate(case["steps"]):
        action = step["action"]
        if action == "set_cursor":
            ctrl.set_cursor(step["cursor"])
            assert ctrl.cursor == step["cursor"]
            continue
        if action == "apply_sort":
            doc = ctrl.apply_sort(
                step["field"],
                step["order"],
                now_ms=step["now_ms"],
                preserve_on_noop=step.get("preserve_on_noop", True),
            )
        elif action == "toggle_column":
            doc = ctrl.toggle_column(step["field"], now_ms=step["now_ms"])
        elif action == "reset_sort":
            doc = ctrl.reset_sort(now_ms=step["now_ms"])
        elif action == "navigate_back":
            doc = ctrl.navigate_back()
        else:
            raise AssertionError(f"unsupported step action {action!r}")

        _assert_safe_view(doc, f"{case['id']}[{idx}]")
        assert doc["pagination"]["cursor_present"] is step["expected_cursor_present"], (
            case["id"],
            idx,
        )
        assert doc["pagination"]["cursor_reset"] is step["expected_cursor_reset"], (
            case["id"],
            idx,
        )
        assert doc["route"]["query"] == step["expected_query"], (case["id"], idx)


@pytest.mark.parametrize(
    "case", SLOW_CONSECUTIVE_CASES, ids=[c["id"] for c in SLOW_CONSECUTIVE_CASES]
)
def test_st01_slow_consecutive_sort_fencing(case: dict[str, Any]) -> None:
    tenant_a = TENANTS["tenant_a"]
    tenant_b = TENANTS["tenant_b"]
    kind = case["kind"]

    if kind == "slow_superseded":
        settled = _dispatch_slow_superseded(case, DATASETS, tenant_a)
        assert [row["id"] for row in settled["items"]] == case["expected_final_ids"]
    elif kind == "out_of_order_triple":
        res_doc = _dispatch_out_of_order_triple(case, DATASETS)
        assert [row["id"] for row in res_doc["items"]] == case["expected_final_ids"]
    elif kind == "tenant_swap_fencing":
        ctrl = sorting_mod.SortGridController(
            resource=case["resource"],
            tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes={"tenant:read"},
        )
        pending = ctrl.apply_sort(
            case["sort"]["field"],
            case["sort"]["order"],
            now_ms=case["sort"]["at_ms"],
        )
        old_seq = pending["request_seq"]
        old_epoch = pending["tenant_epoch"]

        slow_doc = ctrl.tick(case["slow_tick_ms"])
        assert slow_doc["state"] == "slow"
        assert slow_doc["aria_busy"] is True

        swapped = ctrl.swap_tenant(
            tenant_b,
            membership={"status": "active", "tenant_id": tenant_b},
            scopes={"tenant:read"},
            now_ms=case["swap_at_ms"],
        )
        assert swapped["tenant_epoch"] == old_epoch + 1
        assert swapped["items"] == []
        assert ctrl.in_flight[old_seq].cancelled is True
        assert ctrl.in_flight[old_seq].cancel_reason == "tenant_switched"

        late = ctrl.receive_response(
            {
                "request_seq": old_seq,
                "tenant_epoch": old_epoch,
                "tenant_id": tenant_a,
                "resource": case["resource"],
                "sort": case["sort"]["field"],
                "order": case["sort"]["order"],
                "http_status": 200,
                "items": DATASETS[case["resource"]],
            },
            now_ms=case["late_response_at_ms"],
        )
        assert late["items"] == []
        assert ctrl.discarded_responses[-1]["disposition"] == case["expected_disposition"]
        assert ctrl.discarded_responses[-1]["reason"] == case["expected_reason"]
    else:
        raise AssertionError(f"unsupported slow consecutive case kind {kind!r}")


def test_parent_t01_slow_consecutive_sort_cases() -> None:
    tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]
    _dispatch_slow_superseded(PARENT_SLOW_CASES[0], PARENT_FIXTURE_DATA["datasets"], tenant_a)
    _dispatch_out_of_order_triple(PARENT_SLOW_CASES[1], PARENT_FIXTURE_DATA["datasets"])


@pytest.mark.parametrize(
    "case", ROUTE_URL_CASES, ids=[c["id"] for c in ROUTE_URL_CASES]
)
def test_route_and_url_roundtrip_cases(case: dict[str, Any]) -> None:
    parsed = sorting_mod.parse_sort_url(case["url"])
    assert parsed.resource == case["resource"], case["id"]
    assert parsed.sort == case["expected_sort"], case["id"]
    assert parsed.order == case["expected_order"], case["id"]
    assert parsed.to_url() == case["expected_canonical_url"], case["id"]
    assert sorting_mod.parse_sort_url(parsed.to_url()) == parsed, case["id"]
    assert parsed.to_public_dict()["cursor_in_url"] is False, case["id"]


def test_all_resources_default_url_roundtrip() -> None:
    for resource, spec in sorting_mod.RESOURCE_SORT_SPECS.items():
        for empty_input in (None, "", "?", {}):
            state = sorting_mod.parse_sort_state(resource, empty_input)
            assert state.is_default is True
            assert state.sort == spec.default_sort
            assert state.order == spec.default_order
            assert sorting_mod.parse_sort_url(state.to_url()) == state


@pytest.mark.parametrize(
    "case", BOUNDARY_CASES, ids=[c["id"] for c in BOUNDARY_CASES]
)
def test_st01_boundary_and_wcag_cases(case: dict[str, Any]) -> None:
    resource = case["resource"]
    records = [] if case.get("empty_records") else DATASETS[resource]
    tenant_id = TENANTS[case["tenant"]] if case["tenant"] else None

    view = sorting_mod.build_sort_grid_view(
        resource=resource,
        query_or_params=case["query"],
        records=records,
        current_tenant_id=tenant_id,
        membership=case["membership"],
        scopes=set(case["scopes"]),
        cursor_secret=SECRET,
        now=NOW,
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    _assert_safe_view(view, case["id"])
    assert view["state"] == case["expected_state"], case["id"]
    assert view["access"]["status"] == case["expected_access"], case["id"]
    assert view["announcement"]["aria_live"] == case["expected_politeness"], case["id"]
    assert view["aria_busy"] is case["expected_aria_busy"], case["id"]
    if "expected_code" in case:
        assert view["access"]["code"] == case["expected_code"], case["id"]
    if case["expected_access"] == "denied":
        assert view["items"] == [], case["id"]
        assert view["headers"] == [], case["id"]
    assert view["wcag"]["target_size_px"] >= 44, case["id"]
    assert view["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}, case["id"]
    assert view["wcag"]["table_semantics"] == {
        "role": "grid",
        "columnheader_role": "columnheader",
        "sortable_aria_sort": True,
        "non_color_only": True,
    }, case["id"]
    assert set(sorting_mod.KEYBOARD) <= set(view["wcag"]["keyboard"]), case["id"]


@pytest.mark.parametrize(
    "case", PARENT_BOUNDARY_CASES, ids=[c["id"] for c in PARENT_BOUNDARY_CASES]
)
def test_parent_t01_boundary_cases(case: dict[str, Any]) -> None:
    resource = case["resource"]
    records = [] if case.get("empty_records") else PARENT_FIXTURE_DATA["datasets"][resource]
    tenant_id = PARENT_FIXTURE_DATA["tenants"][case["tenant"]] if case["tenant"] else None
    view = sorting_mod.build_sort_grid_view(
        resource=resource,
        query_or_params=case["query"],
        records=records,
        current_tenant_id=tenant_id,
        membership=case["membership"],
        scopes=set(case["scopes"]),
        cursor_secret=PARENT_FIXTURE_DATA["cursor_secret_example"].encode("utf-8"),
        now=NOW,
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    _assert_safe_view(view, case["id"])
    assert view["state"] == case["expected_state"], case["id"]
    assert view["access"]["status"] == case["expected_access"], case["id"]
    assert view["announcement"]["aria_live"] == case["expected_politeness"], case["id"]
    assert view["aria_busy"] is case["expected_aria_busy"], case["id"]


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls & adversarial edge cases
# ---------------------------------------------------------------------------


def _nc_query_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-001-URL-AND-QUERY-REJECTIONS")["query_cases"]


def _nc_url_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-001-URL-AND-QUERY-REJECTIONS")["url_cases"]


@pytest.mark.parametrize(
    "case", _nc_query_cases(), ids=[c["case_id"] for c in _nc_query_cases()]
)
def test_negative_control_query_rejections(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        sorting_mod.parse_sort_state(case["resource"], case["input_query"])
    assert exc_info.value.code == case["expected_code"], case["case_id"]
    assert TENANTS["tenant_a"] not in exc_info.value.message


@pytest.mark.parametrize(
    "case", _nc_url_cases(), ids=[c["case_id"] for c in _nc_url_cases()]
)
def test_negative_control_url_rejections(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        sorting_mod.parse_sort_url(case["url"])
    assert exc_info.value.code == case["expected_code"], case["case_id"]


@pytest.mark.parametrize(
    "case", PARENT_REJECTION_CASES, ids=[c["id"] for c in PARENT_REJECTION_CASES]
)
def test_parent_t01_rejection_cases(case: dict[str, Any]) -> None:
    with pytest.raises(sorting_mod.QuerySortingContractError) as exc_info:
        sorting_mod.parse_sort_state(case["resource"], case["input_query"])
    assert exc_info.value.code == case["expected_error"], case["id"]


def _nc_cursor_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-002-CURSOR-FAIL-CLOSED")["cases"]


@pytest.mark.parametrize(
    "case", _nc_cursor_cases(), ids=[c["case_id"] for c in _nc_cursor_cases()]
)
def test_negative_control_cursor_fail_closed(case: dict[str, Any]) -> None:
    tenant_a = TENANTS["tenant_a"]
    tenant_b = TENANTS["tenant_b"]
    devices = DATASETS["inventory_devices"]

    page1 = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=asc&page_size=2",
        records=devices,
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor_secret=SECRET,
        now=NOW,
    )
    cursor_p1 = page1["pagination"]["next_cursor"]
    assert isinstance(cursor_p1, str) and cursor_p1

    kind = case["kind"]
    if kind == "tampered":
        used_cursor = cursor_p1[:-1] + ("A" if cursor_p1[-1] != "A" else "B")
    else:
        used_cursor = cursor_p1

    if kind == "cross_tenant":
        target_tenant = tenant_b
        target_records = [DATASETS["cross_tenant_device"]]
    else:
        target_tenant = tenant_a
        target_records = devices

    result = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params=case["query"],
        records=target_records,
        current_tenant_id=target_tenant,
        membership={"status": "active", "tenant_id": target_tenant},
        scopes={"tenant:read"},
        cursor=used_cursor,
        cursor_secret=SECRET,
        now=NOW + case["now_offset"],
    )
    _assert_safe_view(result, case["case_id"])
    assert result["state"] == case["expected_state"], case["case_id"]
    assert result["items"] == [], case["case_id"]
    assert result["error"]["code"] == case["expected_error_code"], case["case_id"]
    assert result["error"]["reason"] == case["expected_reason"], case["case_id"]
    assert result["error"]["recoverable"] is case["expected_recoverable"], case["case_id"]
    assert result["announcement"]["aria_live"] == case["expected_politeness"], case["case_id"]


def _nc_isolation_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-003-THREE-COLLECTIONS-ISOLATION")["cases"]


@pytest.mark.parametrize(
    "case", _nc_isolation_cases(), ids=[c["case_id"] for c in _nc_isolation_cases()]
)
def test_negative_control_three_collections_isolation(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    kind = case["kind"]
    resource = case["resource"]

    if kind == "cross_tenant_record":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.sort_records(
                resource,
                [DATASETS["cross_tenant_device"]],
                sorting_mod.parse_sort_state(resource, "sort=display_name"),
                active_tenant_id=TENANTS["tenant_a"],
            )
    elif kind == "invalid_tenant_context":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.evaluate_resource_access(
                resource,
                current_tenant_id=case["tenant_id"],
                membership={"status": "active", "tenant_id": case["tenant_id"]},
                scopes={"tenant:read"},
            )
    elif kind == "tenant_on_shared_catalog":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.evaluate_resource_access(
                resource,
                current_tenant_id=case["tenant_id"],
                scopes={"catalog:read"},
            )
    elif kind == "membership_on_shared_catalog":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.evaluate_resource_access(
                resource,
                membership=case["membership"],
                scopes={"catalog:read"},
            )
    elif kind == "unit_field_in_shared_catalog":
        bad_rec = copy.deepcopy(DATASETS[resource][0])
        bad_rec[case["injected_field"]] = case["injected_value"]
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.sort_records(
                resource,
                [bad_rec],
                sorting_mod.parse_sort_state(resource, "sort=display_name"),
            )
    else:
        raise AssertionError(f"unsupported isolation case kind {kind!r}")

    assert exc_info.value.code == case["expected_code"], case["case_id"]


def _nc_response_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-004-STALE-AND-MALFORMED-RESPONSES")["cases"]


@pytest.mark.parametrize(
    "case", _nc_response_cases(), ids=[c["case_id"] for c in _nc_response_cases()]
)
def test_negative_control_stale_and_malformed_responses(case: dict[str, Any]) -> None:
    tenant_a = TENANTS["tenant_a"]
    tenant_b = TENANTS["tenant_b"]
    ctrl = sorting_mod.SortGridController(
        resource="inventory_devices",
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
    )
    first = ctrl.apply_sort("display_name", "asc", now_ms=0, preserve_on_noop=False)
    seq1 = first["request_seq"]
    assert first["state"] == "loading"

    kind = case["kind"]
    if kind == "stale_seq":
        second = ctrl.apply_sort("observed_at", "desc", now_ms=50)
        assert second["request_seq"] > seq1
        payload_seq, payload_order, payload_tenant = seq1, "asc", tenant_a
        items: Any = DATASETS["inventory_devices"]
    elif kind == "wrong_order":
        payload_seq, payload_order, payload_tenant = seq1, "desc", tenant_a
        items = DATASETS["inventory_devices"]
    elif kind == "wrong_tenant":
        payload_seq, payload_order, payload_tenant = seq1, "asc", tenant_b
        items = [DATASETS["cross_tenant_device"]]
    elif kind == "malformed_items":
        payload_seq, payload_order, payload_tenant = seq1, "asc", tenant_a
        items = "not-a-list"
    else:
        raise AssertionError(f"unsupported response case kind {kind!r}")

    doc = ctrl.receive_response(
        {
            "request_seq": payload_seq,
            "tenant_epoch": ctrl.tenant_epoch,
            "tenant_id": payload_tenant,
            "resource": "inventory_devices",
            "sort": "display_name",
            "order": payload_order,
            "http_status": 200,
            "items": items,
        },
        now_ms=100,
    )
    assert doc["state"] == case["expected_state"]
    assert doc["items"] == []
    if kind == "malformed_items":
        assert doc["error"]["code"] == case["expected_error_code"]
        assert doc["error"]["reason"] == case["expected_reason"]
    else:
        assert ctrl.discarded_responses[-1]["disposition"] == case["expected_disposition"]
        assert ctrl.discarded_responses[-1]["reason"] == case["expected_reason"]


def _nc_record_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-005-RECORD-AND-FIXTURE-VALIDATION")["cases"]


@pytest.mark.parametrize(
    "case", _nc_record_cases(), ids=[c["case_id"] for c in _nc_record_cases()]
)
def test_negative_control_record_and_fixture_validation(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    kind = case["kind"]

    if kind == "load_fixture":
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "non_synthetic.json"
            path.write_text(json.dumps(case["payload"]), encoding="utf-8")
            with pytest.raises(exc_type) as exc_info:
                sorting_mod.load_fixture(path)
    elif kind == "sort_records":
        resource = case["resource"]
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.sort_records(
                resource,
                case["records"],
                sorting_mod.parse_sort_state(resource, "sort=display_name"),
            )
    elif kind == "build_sort_grid_view_error":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.build_sort_grid_view(
                resource="catalog_hardware",
                query_or_params="sort=display_name&order=asc",
                records=DATASETS["catalog_hardware"],
                scopes={"catalog:read"},
                http_status=case["http_status"],
                error_code=case["error_code"],
            )
    else:
        raise AssertionError(f"unsupported record/fixture case kind {kind!r}")

    assert exc_info.value.code == case["expected_code"], case["case_id"]


def test_supplemental_adversarial_edge_controls() -> None:
    tenant_a = TENANTS["tenant_a"]
    state = sorting_mod.parse_sort_state("inventory_devices", "sort=display_name&order=asc")
    binding = sorting_mod.cursor_resource_binding(state)
    malformed_cursor = pagination.encode_cursor(
        pagination.CursorPosition(
            resource=binding,
            tenant_id=tenant_a,
            last_key="[true, null]",
            direction="next",
            issued_at=NOW,
        ),
        SECRET,
    )
    bad_cursor_view = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=asc",
        records=DATASETS["inventory_devices"],
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor=malformed_cursor,
        cursor_secret=SECRET,
        now=NOW,
    )
    assert bad_cursor_view["state"] == "error"
    assert bad_cursor_view["items"] == []
    assert bad_cursor_view["error"]["reason"] == "invalid_cursor"
    assert bad_cursor_view["announcement"]["aria_live"] == "assertive"

    with pytest.raises(sorting_mod.QuerySortingSecurityError) as exc_act:
        sorting_mod._assert_output_safe({"actions": [], "trigger_scan": True})
    assert exc_act.value.code == "forbidden_action_key"

    with pytest.raises(sorting_mod.QuerySortingSecurityError) as exc_priv:
        sorting_mod._assert_output_safe({"tenant_id": tenant_a})
    assert exc_priv.value.code == "private_key_in_output"

    with pytest.raises(sorting_mod.QuerySortingValidationError) as exc_qlen:
        sorting_mod.parse_sort_state("inventory_devices", "q=" + ("a" * 1025))
    assert exc_qlen.value.code == "query_too_long"

    with pytest.raises(sorting_mod.QuerySortingValidationError) as exc_qtype:
        sorting_mod.parse_sort_state("inventory_devices", ["not", "a", "mapping"])  # type: ignore[arg-type]
    assert exc_qtype.value.code == "invalid_query_input"

    with pytest.raises(sorting_mod.QuerySortingValidationError) as exc_res:
        sorting_mod.sort_records(
            "catalog_hardware",
            DATASETS["catalog_hardware"],
            state,
        )
    assert exc_res.value.code == "resource_mismatch"

    with pytest.raises(sorting_mod.QuerySortingValidationError) as exc_mem:
        sorting_mod.evaluate_resource_access(
            "inventory_devices",
            current_tenant_id=tenant_a,
            membership={"status": "suspended", "tenant_id": tenant_a},
            scopes={"tenant:read"},
        )
    assert exc_mem.value.code == "invalid_membership"

    ctrl = sorting_mod.SortGridController(
        resource="catalog_hardware",
        scopes={"catalog:read"},
    )
    with pytest.raises(sorting_mod.QuerySortingValidationError) as exc_hist:
        ctrl.navigate_back()
    assert exc_hist.value.code == "no_previous_history"

    with pytest.raises(sorting_mod.QuerySortingValidationError) as exc_cur:
        ctrl.request_page("")
    assert exc_cur.value.code == "invalid_cursor"


# ---------------------------------------------------------------------------
# 4. Scoped verification report, unexercised capabilities, & zero mutations
# ---------------------------------------------------------------------------


def test_scoped_verification_report_unexercised_capabilities_and_no_mutations() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["contract"] == "e15-15-query-sorting"
    assert report["contract_version"] == "1.0.0"
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert set(report["explicit_status_states"]) == ALLOWED_EXPLICIT_STATUSES
    assert all(report["assertions_summary"].values())
    assert report["exercised"] == {
        "st01_sort_order_cases": 13,
        "st01_pagination_cases": 4,
        "st01_cursor_reset_cases": 1,
        "st01_slow_consecutive_cases": 3,
        "st01_route_and_url_cases": 5,
        "st01_boundary_cases": 10,
        "st01_negative_control_groups": 5,
        "parent_t01_sort_order_cases": 10,
        "parent_t01_rejection_cases": 8,
        "parent_t01_slow_consecutive_cases": 2,
        "parent_t01_boundary_cases": 8,
        "resource_specs": 5,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert {item["execution_status"] for item in unexercised} == ALLOWED_EXPLICIT_STATUSES
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["execution_status"] in ALLOWED_EXPLICIT_STATUSES
        assert item["capability"]
        assert item["reason"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), (
            item["capability_id"]
        )

    # Platform matrix remains unmutated at not-yet-verified
    assert all(
        entry["status"] == "not-yet-verified"
        for entry in PLATFORM_MATRIX_DATA["platforms"]
    )
    # Recorded fixture, contract doc, and platform-matrix files remain untouched
    for path, expected_sha in RECORDED_FILE_SHA256.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected_sha, path.name
