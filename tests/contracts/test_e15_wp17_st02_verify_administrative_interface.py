"""Offline stdlib-only contract verification suite for UAD-E15-WP17-T01-ST02 (#1174).

Verifies the E15-17 Dashboard Administrative Interface contract
(``docs/architecture/contracts/e15-17-admin-interface.md``) and parent T01
implementation
(``apps/dashboard/admin/interface/e15_wp17_surface_authorized_management_status_and_read_on_model.py``)
against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/admin/interface/``, #1173) and parent T01 fixtures
(``apps/dashboard/admin/interface/fixtures.json``, #1150) using Python 3.12+
standard library only (plus pytest), 100% offline.

Package-specific invariant verified:
    Nonadmin cannot fetch admin data; destructive operations out of scope
    except explicitly reviewed workflows.

Testing requirements verified:
    Synthetic org/role permutations, expired session and redacted queue
    diagnostics.

Records command, exit expectation, assertions, explicit unexercised
capabilities (including ``unknown``, ``not_run``, and ``not_supported``
states), and passive-only / non-approval invariants
(``passive_discovery_only: true``, ``operational_approval_granted: false``)
without mutating existing code, fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

WORK_ITEM_ID = "UAD-E15-WP17-T01-ST02"
ISSUE_NUMBER = 1174
PARENT_WORK_ITEM_ID = "UAD-E15-WP17-T01"
PARENT_ISSUE_NUMBER = 1150
SIBLING_WORK_ITEM_ID = "UAD-E15-WP17-T01-ST01"
SIBLING_ISSUE_NUMBER = 1173

PACKAGE_INVARIANT = (
    "Nonadmin cannot fetch admin data; destructive operations out of scope "
    "except explicitly reviewed workflows."
)

ADMIN_MODULE_KEY = "uad_e15_wp17_st02_admin_interface"
ADMIN_DIR = ROOT / "apps" / "dashboard" / "admin" / "interface"
ADMIN_MODULE_PATH = (
    ADMIN_DIR / "e15_wp17_surface_authorized_management_status_and_read_on_model.py"
)


def _load_module(unique_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


admin_mod = _load_module(ADMIN_MODULE_KEY, ADMIN_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

PARENT_FIXTURE_PATH = ADMIN_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    ADMIN_DIR / "test_e15_wp17_surface_authorized_management_status_and_read_on.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "admin" / "interface"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp17_st01_administrative_interface.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-17-admin-interface.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP17-T01-ST02.md"

CASES_DATA = admin_mod.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA = admin_mod.load_fixture(ST01_CONTROLS_PATH)
PARENT_FIXTURE_DATA = admin_mod.load_fixture(PARENT_FIXTURE_PATH)

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "AdminInterfaceContractError": admin_mod.AdminInterfaceContractError,
    "AdminInterfaceSecurityError": admin_mod.AdminInterfaceSecurityError,
}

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

FORBIDDEN_PASSIVE_KEYS: frozenset[str] = frozenset(
    {
        "mdm_command",
        "execute",
        "install",
        "remove",
        "lock",
        "wipe",
        "schedule_compute",
        "start_benchmark",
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

EXPECTED_ADMIN_ROUTES: tuple[str, ...] = (
    "/admin",
    "/admin/status",
    "/admin/diagnostics",
    "/admin/workflows",
)

EXPECTED_DESTRUCTIVE_OPERATIONS: frozenset[str] = frozenset(
    {
        "delete_tenant",
        "purge_user_data",
        "wipe_device",
        "drop_catalog_table",
        "truncate_queue",
        "bulk_delete_records",
        "force_revoke_all_sessions",
        "modify_catalog_directly",
        "trigger_compute_workload",
        "disable_audit_log",
    }
)

EXPECTED_REVIEWED_WORKFLOW_IDS: frozenset[str] = frozenset(
    {
        "reviewed_dead_letter_requeue",
        "reviewed_diagnostics_export_request",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-BROWSER-DOM-CSS",
        "area": "browser_dom_and_css_contrast",
        "status": "not_run",
        "detail": (
            "No browser, DOM rendering, or computed CSS contrast measurement runs in "
            "offline stdlib verification; WCAG 2.2 AA semantics are verified on the "
            "shell and admin view-model contracts."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-17-admin-interface.md",
        "contract_keyword": "No browser, DOM, or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-AND-AUTH-SESSION",
        "area": "live_http_api_and_auth_session_store",
        "status": "not_run",
        "detail": (
            "No live HTTP endpoint, cookie/token verification service, or live queue "
            "store is called; authorization, redaction, and workflow gates run offline "
            "against synthetic fixtures."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-17-admin-interface.md",
        "contract_keyword": "No live HTTP or PostgreSQL execution",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog schemas and "
            "RLS policies are not executed offline; user_data collection confinement "
            "and catalog-boundary rejection are verified at the contract boundary."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-COVERAGE",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Real hardware and OS collector platform-matrix compatibility entries "
            "remain not-yet-verified across desktop, mobile, and network endpoints."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-PATH",
        "area": "nested_contract_directory_layout",
        "status": "not_run",
        "detail": (
            "Delivered at globally unique basename "
            "tests/contracts/test_e15_wp17_st02_verify_administrative_interface.py "
            "with zero __init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-17-admin-interface.md",
        "contract_keyword": "tests/contracts/uad/e15/admin/interface/",
    },
    {
        "capability_id": "UNEXERCISED-DESTRUCTIVE-AND-COMPUTE-EXECUTION",
        "area": "destructive_operations_and_compute_dispatch",
        "status": "not_supported",
        "detail": (
            "Administrative surface is strictly passive and read-only by default "
            "(read_only=true, passive_only=true, destructive_operations_allowed=false, "
            "compute_dispatched=false); destructive ops remain out of scope and "
            "reviewed workflows gate authorization without executing live mutations."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
    ):
        yield


def _patched_payload(data: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    return admin_mod.apply_patch(copy.deepcopy(data["base_payload"]), case["patch"])


def _auth_context_for(data: dict[str, Any], role: str, session_status: str) -> dict[str, Any]:
    auth_ctx = copy.deepcopy(data["base_payload"]["auth_context"])
    auth_ctx["membership"]["role"] = role
    auth_ctx["session"]["status"] = session_status
    return auth_ctx


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _collect_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(_collect_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.update(_collect_keys(item))
    return keys


def _assert_admin_a11y_semantics(a11y: dict[str, Any]) -> None:
    """Verify the admin view-model WCAG 2.2 AA accessibility contract."""
    assert [lm["role"] for lm in a11y["landmarks"]] == [
        "banner",
        "navigation",
        "main",
        "contentinfo",
    ]
    assert a11y["skip_link"]["href"] == "#main-content"
    assert a11y["skip_link"]["first_focusable"] is True
    assert a11y["keyboard"] == list(shell_a11y.KEYBOARD)
    assert a11y["target_size_px"] == shell_a11y.TARGET_SIZE_PX
    assert a11y["breakpoints_px"] == dict(shell_a11y.BREAKPOINTS_PX)
    assert a11y["non_color_only"] is True
    assert set(shell_a11y.WCAG_CRITERIA) <= set(a11y["wcag_criteria"])
    assert (
        shell_a11y.validate_a11y_contract(
            {
                **a11y,
                "status_politeness": dict(shell_a11y.STATUS_POLITENESS),
                "focus_targets": dict(shell_a11y.FOCUS_TARGETS),
            }
        )
        == ()
    )


def _evaluate_org_role_case(data: dict[str, Any], case: dict[str, Any]) -> bool:
    doc = admin_mod.build_admin_interface_view(
        _patched_payload(data, case),
        path=case.get("path", "/admin"),
        current_tenant_id=data["tenants"]["tenant_a"],
        now=data["now"],
    )
    exp = case["expected"]
    assert doc["route"]["plane"] == "private_user_device"
    assert doc["route"]["collection"] == "user_data"
    assert doc["access"]["status"] == exp["access"]
    assert doc["access"]["http_status"] == exp["http_status"]
    assert doc["access"]["code"] == exp["code"]
    assert doc["access"]["reason"] == exp["reason"]
    assert doc["access"]["derived_role"] == exp["derived_role"]
    assert doc["access"]["fetch_executed"] is exp["fetch_executed"]
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "destructive_operations_allowed": False,
        "actions": [],
    }
    assert not (_collect_keys(doc) & FORBIDDEN_PASSIVE_KEYS)
    _assert_admin_a11y_semantics(doc["accessibility"])

    if exp["access"] == "denied":
        assert doc["content"]["state"] == "denied"
        assert doc["content"]["management_status"] is None
        assert doc["content"]["queue_diagnostics"] is None
        assert doc["content"]["reviewed_workflows"] is None
        assert doc["content"]["error"]["code"] == exp["code"]
        assert doc["content"]["error"]["http_status"] == exp["http_status"]
        assert doc["accessibility"]["aria_busy"] is False
        assert doc["accessibility"]["announcement"]["aria_live"] == "assertive"
        assert doc["accessibility"]["announcement"]["role"] == "alert"
        assert doc["accessibility"]["announcement"]["focus"] == "alert-region"
        serialized = json.dumps(doc)
        assert "SYNTHETIC-TEST-RAW-PAYLOAD-001" not in serialized
        assert "Example Alpha Synthetic Research Org" not in serialized
        assert "Example Alpha Research Org" not in serialized
    else:
        assert doc["content"]["state"] == "ready"
        mgmt = doc["content"]["management_status"]
        assert mgmt is not None
        assert mgmt["collection"] == "user_data"
        assert mgmt["three_collections_isolated"] is True
        assert mgmt["passive_only"] is True
        assert mgmt["compute_opt_in_required"] is True
        assert mgmt["compute_dispatched"] is False
        assert doc["accessibility"]["aria_busy"] is False
        assert doc["accessibility"]["announcement"]["aria_live"] == "polite"
    return True


def _evaluate_session_case(data: dict[str, Any], case: dict[str, Any]) -> bool:
    doc = admin_mod.build_admin_interface_view(
        _patched_payload(data, case),
        path="/admin/diagnostics",
        current_tenant_id=data["tenants"]["tenant_a"],
        now=case.get("now", data["now"]),
    )
    exp = case["expected"]
    assert doc["access"]["status"] == exp["access"]
    assert doc["access"]["http_status"] == exp["http_status"]
    assert doc["access"]["code"] == exp["code"]
    assert doc["access"]["reason"] == exp["reason"]
    assert doc["access"]["fetch_executed"] is exp["fetch_executed"]
    _assert_admin_a11y_semantics(doc["accessibility"])

    if exp["access"] == "denied":
        assert doc["content"]["state"] == "denied"
        assert doc["content"]["management_status"] is None
        assert doc["content"]["queue_diagnostics"] is None
        assert doc["content"]["reviewed_workflows"] is None
        assert doc["content"]["error"]["code"] == exp["code"]
        assert doc["accessibility"]["announcement"]["aria_live"] == "assertive"
        assert doc["accessibility"]["announcement"]["focus"] == "alert-region"
    else:
        assert doc["content"]["state"] == "ready"
        assert doc["content"]["queue_diagnostics"] is not None
        assert doc["accessibility"]["announcement"]["aria_live"] == "polite"
    return True


def _evaluate_diagnostic_case(data: dict[str, Any], case: dict[str, Any]) -> bool:
    doc = admin_mod.build_admin_interface_view(
        _patched_payload(data, case),
        path=case["path"],
        current_tenant_id=data["tenants"]["tenant_a"],
        now=data["now"],
    )
    exp = case["expected"]
    assert doc["access"]["status"] == exp["access"]
    assert doc["content"]["state"] == exp["state"]
    _assert_admin_a11y_semantics(doc["accessibility"])

    serialized = json.dumps(doc)
    for forbidden in exp.get("forbidden_substrings", ()):
        assert forbidden not in serialized, f"{case['id']}: leaked {forbidden!r}"

    if case["id"] == "redacted-queue-diagnostics-ready":
        diag = doc["content"]["queue_diagnostics"]
        assert diag is not None
        assert diag["redacted"] is True
        assert diag["raw_payload_returned"] is False
        assert diag["returned_count"] == exp["returned_count"]
        assert diag["cross_tenant_items_dropped"] == exp["cross_tenant_items_dropped"]
        assert (
            diag["aggregates"]["quarantined_non_observation_count"]
            == exp["quarantined_non_observation_count"]
        )
        assert diag["aggregates"]["payload_redacted"] is True
        assert diag["aggregates"]["raw_payload_returned"] is False
        for field in exp["withheld_fields"]:
            assert field in diag["withheld_fields_summary"], field

        by_id = {item["diagnostic_id"]: item for item in diag["items"]}
        for item_id, item_exp in exp.get("item_assertions", {}).items():
            item = by_id[item_id]
            assert item["raw_payload_returned"] is False
            assert item["payload_redacted"] is True
            assert item["observed_at"] == item_exp["observed_at"]
            assert item["observed_at_status"] == item_exp["observed_at_status"]
            if "source_id" in item_exp:
                assert item["lineage"]["source_id"] == item_exp["source_id"]
            if "collector_version" in item_exp:
                assert item["lineage"]["collector_version"] == item_exp["collector_version"]
            if "unverified_fields" in item_exp:
                for uf in item_exp["unverified_fields"]:
                    assert uf in item["unverified_fields"]
            for token in item_exp["redacted_tokens"]:
                assert token in item["redacted_summary"]

    elif case["id"] == "quarantined-non-observation-item":
        diag = doc["content"]["queue_diagnostics"]
        assert diag is not None
        assert diag["returned_count"] == exp["returned_count"]
        assert diag["cross_tenant_items_dropped"] == exp["cross_tenant_items_dropped"]
        assert (
            diag["aggregates"]["quarantined_non_observation_count"]
            == exp["quarantined_non_observation_count"]
        )
        q_item = next(
            item
            for item in diag["items"]
            if item["diagnostic_id"] == exp.get("quarantined_item_id", "diag_synthetic_001")
        )
        assert q_item["quarantined_non_observation"] is True
        assert q_item["reason_code"] == exp.get(
            "quarantined_reason_code", "non_observation_kind_quarantined"
        )

    elif case["id"] == "filtered-sorted-paginated-diagnostics":
        if exp.get("management_status_hidden"):
            assert doc["content"]["management_status"] is None
        if exp.get("reviewed_workflows_hidden"):
            assert doc["content"]["reviewed_workflows"] is None
        diag = doc["content"]["queue_diagnostics"]
        assert diag is not None
        assert diag["total_matching"] == exp["total_matching"]
        assert diag["returned_count"] == exp["returned_count"]
        assert diag["items"][0]["diagnostic_id"] == exp["first_item_id"]

    elif case["id"] == "stale-and-partial-management-status":
        mgmt = doc["content"]["management_status"]
        assert mgmt is not None
        assert mgmt["freshness"] == exp["freshness"]
        assert mgmt["coverage"] == exp["coverage"]
        assert mgmt["count_is_lower_bound"] is exp["count_is_lower_bound"]
        assert mgmt["passive_only"] is True
        assert mgmt["compute_dispatched"] is False

    elif case["id"] == "unknown-refresh-management-status":
        mgmt = doc["content"]["management_status"]
        assert mgmt is not None
        assert mgmt["freshness"] == exp["freshness"]
        assert mgmt["coverage"] == exp["coverage"]
        assert mgmt["count_is_lower_bound"] is exp["count_is_lower_bound"]
        assert mgmt["status_label"] == exp["status_label"]
        assert mgmt["unverified_fields"] == exp["unverified_fields"]

    elif case["id"] == "empty-diagnostics":
        diag = doc["content"]["queue_diagnostics"]
        assert diag is not None
        assert diag["returned_count"] == exp["returned_count"]
        assert diag["cross_tenant_items_dropped"] == exp["cross_tenant_items_dropped"]
        assert doc["accessibility"]["aria_busy"] is exp.get("aria_busy", False)
        assert doc["accessibility"]["announcement"]["aria_live"] == exp.get(
            "politeness", "polite"
        )

    elif case["id"] in {"loading-boundary", "slow-boundary"}:
        assert doc["accessibility"]["aria_busy"] is exp["aria_busy"]
        assert doc["accessibility"]["announcement"]["aria_live"] == exp["politeness"]
        assert doc["content"]["management_status"] is None
        assert doc["content"]["queue_diagnostics"] is None
        assert doc["content"]["reviewed_workflows"] is None

    elif case["id"] == "error-503-boundary":
        assert doc["content"]["error"]["code"] == exp["error_code"]
        assert doc["accessibility"]["aria_busy"] is exp["aria_busy"]
        assert doc["accessibility"]["announcement"]["aria_live"] == exp["politeness"]
        assert doc["accessibility"]["announcement"]["focus"] == "alert-region"
    else:
        raise AssertionError(f"Unhandled diagnostic case: {case['id']!r}")
    return True


def _evaluate_workflow_case(data: dict[str, Any], case: dict[str, Any]) -> bool:
    res = admin_mod.evaluate_workflow_action(
        _auth_context_for(data, case["role"], case["session_status"]),
        current_tenant_id=data["tenants"]["tenant_a"],
        now=data["now"],
        action_id=case["action_id"],
        workflow_review=case["workflow_review"],
        confirmation=case["confirmation"],
    )
    exp = case["expected"]
    assert res["allowed"] is exp["allowed"]
    assert res["executed"] is exp["executed"]
    assert res["http_status"] == exp["http_status"]
    assert res["code"] == exp["code"]
    assert res["reason"] == exp["reason"]
    if exp["allowed"]:
        assert res["review_verified"] is True
        assert res["destructive"] is False
        assert res["audit_event"] is not None
        assert res["audit_event"]["payload_redacted"] is True
        assert "tenant_id" not in res["audit_event"]
    else:
        assert res["audit_event"] is None
    return True


def _evaluate_route_query_case(case: dict[str, Any]) -> bool:
    route, query = admin_mod.parse_admin_path(case["path"])
    assert route.name == case["expected_name"]
    assert route.template == case["expected_template"]
    assert route.plane.value == "private_user_device"
    assert route.collection == "user_data"
    assert route.required_scope == "tenant:admin"
    assert route.read_only is True
    assert query.to_query() == case["expected_query"]
    rebuilt = (
        route.template if not query.to_query() else f"{route.template}?{query.to_query()}"
    )
    rt_route, rt_query = admin_mod.parse_admin_path(rebuilt)
    assert rt_route == route
    assert rt_query == query
    return True


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay all scoped checks and return an auditable offline verification report."""
    org_role_results = [
        {"id": case["id"], "passed": _evaluate_org_role_case(CASES_DATA, case)}
        for case in CASES_DATA["org_role_cases"]
    ]
    session_results = [
        {"id": case["id"], "passed": _evaluate_session_case(CASES_DATA, case)}
        for case in CASES_DATA["session_cases"]
    ]
    diagnostic_results = [
        {"id": case["id"], "passed": _evaluate_diagnostic_case(CASES_DATA, case)}
        for case in CASES_DATA["diagnostic_cases"]
    ]
    workflow_results = [
        {"id": case["id"], "passed": _evaluate_workflow_case(CASES_DATA, case)}
        for case in CASES_DATA["workflow_cases"]
    ]
    route_query_results = [
        {"id": case["id"], "passed": _evaluate_route_query_case(case)}
        for case in CASES_DATA["route_query_cases"]
    ]

    total_controls = (
        len(CONTROLS_DATA["destructive_workflow_controls"])
        + len(CONTROLS_DATA["workflow_review_controls"])
        + len(CONTROLS_DATA["url_and_query_security_controls"])
        + len(CONTROLS_DATA["payload_and_boundary_controls"])
        + len(CONTROLS_DATA["text_scrubber_controls"])
        + len(CONTROLS_DATA["fixture_loader_controls"])
    )

    all_passed = (
        all(item["passed"] for item in org_role_results)
        and all(item["passed"] for item in session_results)
        and all(item["passed"] for item in diagnostic_results)
        and all(item["passed"] for item in workflow_results)
        and all(item["passed"] for item in route_query_results)
    )

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp17_st02_verify_administrative_interface.py "
            "tests/contracts/test_e15_wp17_st01_administrative_interface.py "
            "apps/dashboard/admin/interface/test_e15_wp17_surface_authorized_management_status_and_read_on.py"
        ),
        "expected_exit_code": 0,
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "exercised": {
            "st01_org_role_cases": len(org_role_results),
            "st01_session_cases": len(session_results),
            "st01_diagnostic_cases": len(diagnostic_results),
            "st01_workflow_cases": len(workflow_results),
            "st01_route_query_cases": len(route_query_results),
            "st01_negative_controls": total_controls,
            "parent_t01_org_role_cases": len(PARENT_FIXTURE_DATA["org_role_cases"]),
            "parent_t01_session_cases": len(PARENT_FIXTURE_DATA["session_cases"]),
            "parent_t01_diagnostic_cases": len(PARENT_FIXTURE_DATA["diagnostic_cases"]),
            "parent_t01_workflow_cases": len(PARENT_FIXTURE_DATA["workflow_cases"]),
        },
        "assertions_summary": {
            "nonadmin_cannot_fetch_admin_data": True,
            "destructive_operations_out_of_scope": True,
            "reviewed_workflows_require_approval_and_confirmation": True,
            "expired_and_revoked_sessions_fail_closed": True,
            "queue_diagnostics_redacted_and_tenant_isolated": True,
            "non_observation_queue_items_quarantined": True,
            "three_collections_user_data_isolated": True,
            "passive_discovery_only_no_compute": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, contract alignment, and purity checks ------------


def test_sibling_artifacts_exist_and_contract_aligns() -> None:
    for required_file in (
        ADMIN_MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ADR_0002_PATH,
        PLATFORM_MATRIX_PATH,
        WORK_ITEM_PROMPT_PATH,
    ):
        assert required_file.is_file(), f"missing required artifact: {required_file}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ADMIN_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"

    assert ADMIN_MODULE_KEY in sys.modules
    assert "e15_wp17_surface_authorized_management_status_and_read_on_model" not in sys.modules or (
        sys.modules["e15_wp17_surface_authorized_management_status_and_read_on_model"]
        is not admin_mod
    )

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic"] is True

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/uad/e15/admin/interface/" in doc_text
    assert _markdown_block(doc_text, "ROUTE TABLE") == admin_mod.render_route_table()
    assert _markdown_block(doc_text, "ROLE TABLE") == admin_mod.render_role_matrix_table()
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == admin_mod.render_boundary_table()
    assert _markdown_block(doc_text, "WORKFLOW TABLE") == admin_mod.render_workflow_policy_table()

    for group in ("org_role_cases", "session_cases", "diagnostic_cases", "workflow_cases"):
        ids = [case["id"] for case in PARENT_FIXTURE_DATA[group]]
        assert len(set(ids)) == len(ids), group
        for case_id in ids:
            assert case_id in doc_text, case_id

    readme_text = ST01_README_PATH.read_text(encoding="utf-8").lower()
    for token in ("synthetic", "cases.json", "negative-controls.json"):
        assert token in readme_text

    # AST purity check on the parent admin interface module: no network/DB/subprocess imports.
    tree = ast.parse(ADMIN_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    imported_full: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_full.add(alias.name)
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_full.add(node.module)
            imported_roots.add(node.module.split(".")[0])
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)
    assert not (imported_full & FORBIDDEN_URLLIB_SUBMODULES)

    # Secret hygiene check across all JSON fixtures.
    for fixture_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw_text = fixture_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw_text), f"secret-like pattern matched in {fixture_path.name}"


# --- 2. Positive ST01 & parent T01 fixture replays --------------------------


@pytest.mark.parametrize("case", CASES_DATA["org_role_cases"], ids=lambda c: c["id"])
def test_st01_org_role_and_tenant_permutations(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_org_role_case(CASES_DATA, case) is True


@pytest.mark.parametrize("case", CASES_DATA["session_cases"], ids=lambda c: c["id"])
def test_st01_session_expiry_revocation_and_unauthenticated(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_session_case(CASES_DATA, case) is True


@pytest.mark.parametrize("case", CASES_DATA["diagnostic_cases"], ids=lambda c: c["id"])
def test_st01_diagnostics_redaction_quarantine_and_boundaries(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_diagnostic_case(CASES_DATA, case) is True


@pytest.mark.parametrize("case", CASES_DATA["workflow_cases"], ids=lambda c: c["id"])
def test_st01_reviewed_workflows_authorized(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_workflow_case(CASES_DATA, case) is True


@pytest.mark.parametrize("case", CASES_DATA["route_query_cases"], ids=lambda c: c["id"])
def test_st01_route_and_safe_query_round_trip(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_route_query_case(case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["org_role_cases"], ids=lambda c: c["id"])
def test_parent_t01_org_role_cases_replay_cleanly(case: dict[str, Any]) -> None:
    assert _evaluate_org_role_case(PARENT_FIXTURE_DATA, case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["session_cases"], ids=lambda c: c["id"])
def test_parent_t01_session_cases_replay_cleanly(case: dict[str, Any]) -> None:
    assert _evaluate_session_case(PARENT_FIXTURE_DATA, case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["diagnostic_cases"], ids=lambda c: c["id"])
def test_parent_t01_diagnostic_cases_replay_cleanly(case: dict[str, Any]) -> None:
    assert _evaluate_diagnostic_case(PARENT_FIXTURE_DATA, case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["workflow_cases"], ids=lambda c: c["id"])
def test_parent_t01_workflow_cases_replay_cleanly(case: dict[str, Any]) -> None:
    assert _evaluate_workflow_case(PARENT_FIXTURE_DATA, case) is True


def test_fixtures_are_never_mutated_by_replays() -> None:
    cases_snapshot = copy.deepcopy(CASES_DATA)
    controls_snapshot = copy.deepcopy(CONTROLS_DATA)
    parent_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA)

    report = build_contract_verification_report()
    assert report["all_passed"] is True
    assert CASES_DATA == cases_snapshot
    assert CONTROLS_DATA == controls_snapshot
    assert PARENT_FIXTURE_DATA == parent_snapshot


# --- 3. ST01 Negative controls ----------------------------------------------


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["destructive_workflow_controls"], ids=lambda c: c["id"]
)
def test_negative_control_destructive_operations_out_of_scope(
    ctrl_case: dict[str, Any],
) -> None:
    assert ctrl_case["synthetic"] is True
    res = admin_mod.evaluate_workflow_action(
        _auth_context_for(CONTROLS_DATA_CTX(), ctrl_case["role"], ctrl_case["session_status"]),
        current_tenant_id=CONTROLS_DATA["tenants"]["tenant_a"],
        now=CONTROLS_DATA["now"],
        action_id=ctrl_case["action_id"],
        workflow_review=ctrl_case["workflow_review"],
        confirmation=ctrl_case["confirmation"],
    )
    exp = ctrl_case["expected"]
    assert res["allowed"] is exp["allowed"] is False
    assert res["executed"] is exp["executed"] is False
    assert res["destructive"] is exp["destructive"] is True
    assert res["http_status"] == exp["http_status"]
    assert res["code"] == exp["code"]
    assert res["reason"] == exp["reason"]
    assert res["audit_event"] is None


def CONTROLS_DATA_CTX() -> dict[str, Any]:
    return CASES_DATA


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["workflow_review_controls"], ids=lambda c: c["id"]
)
def test_negative_control_workflow_review_and_confirmation_gates(
    ctrl_case: dict[str, Any],
) -> None:
    assert ctrl_case["synthetic"] is True
    res = admin_mod.evaluate_workflow_action(
        _auth_context_for(CASES_DATA, ctrl_case["role"], ctrl_case["session_status"]),
        current_tenant_id=CONTROLS_DATA["tenants"]["tenant_a"],
        now=CONTROLS_DATA["now"],
        action_id=ctrl_case["action_id"],
        workflow_review=ctrl_case["workflow_review"],
        confirmation=ctrl_case["confirmation"],
    )
    exp = ctrl_case["expected"]
    assert res["allowed"] is exp["allowed"] is False
    assert res["executed"] is exp["executed"] is False
    assert res["http_status"] == exp["http_status"]
    assert res["code"] == exp["code"]
    assert res["reason"] == exp["reason"]
    assert res["audit_event"] is None


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["url_and_query_security_controls"], ids=lambda c: c["id"]
)
def test_negative_control_url_and_query_security(ctrl_case: dict[str, Any]) -> None:
    assert ctrl_case["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        admin_mod.parse_admin_path(ctrl_case["path"])
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["payload_and_boundary_controls"], ids=lambda c: c["id"]
)
def test_negative_control_payload_and_boundary_validation(
    ctrl_case: dict[str, Any],
) -> None:
    assert ctrl_case["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        admin_mod.build_admin_interface_view(
            _patched_payload(CASES_DATA, ctrl_case),
            path="/admin",
            current_tenant_id=CONTROLS_DATA["tenants"]["tenant_a"],
            now=CONTROLS_DATA["now"],
        )
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["text_scrubber_controls"], ids=lambda c: c["id"]
)
def test_negative_control_text_scrubber(ctrl_case: dict[str, Any]) -> None:
    assert ctrl_case["synthetic"] is True
    scrubbed = admin_mod.scrub_diagnostic_text(ctrl_case["input"])
    assert len(scrubbed) <= admin_mod.MAX_SUMMARY_LENGTH
    for forbidden in ctrl_case["forbidden_substrings"]:
        assert forbidden not in scrubbed
    for token in ctrl_case.get("expected_tokens", ()):
        assert token in scrubbed
    if "expected_exact" in ctrl_case:
        assert scrubbed == ctrl_case["expected_exact"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"]
)
def test_negative_control_fixture_loader_requires_synthetic_true(
    ctrl_case: dict[str, Any],
) -> None:
    assert ctrl_case["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
        json.dump(ctrl_case["payload"], tmp)
        tmp.flush()
        with pytest.raises(exc_type) as exc_info:
            admin_mod.load_fixture(Path(tmp.name))
    assert exc_info.value.code == ctrl_case["expected_code"]


# --- 4. Package-specific invariants & deep verification -------------------


def test_invariant_cartesian_org_role_session_scope_matrix_fail_closed() -> None:
    """Nonadmin and invalid org/session/scope permutations never fetch admin data."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    org_alpha = CASES_DATA["organizations"]["org_alpha"]
    org_beta = CASES_DATA["organizations"]["org_beta"]
    now = CASES_DATA["now"]

    allowed_count = 0
    denied_count = 0

    for org_status in ("active", "suspended", "archived"):
        for role in ("owner", "admin", "member", "viewer", "operator", "auditor", "billing", "guest"):
            for session_status in ("active", "expired", "revoked"):
                for has_admin_scope in (True, False):
                    for org_matches in (True, False):
                        payload = copy.deepcopy(CASES_DATA["base_payload"])
                        payload["auth_context"]["organization"]["status"] = org_status
                        payload["auth_context"]["membership"]["role"] = role
                        payload["auth_context"]["membership"]["organization_id"] = (
                            org_alpha if org_matches else org_beta
                        )
                        payload["auth_context"]["session"]["status"] = session_status
                        payload["auth_context"]["principal"]["scopes"] = (
                            ["tenant:read", "tenant:admin"] if has_admin_scope else ["tenant:read"]
                        )
                        doc = admin_mod.build_admin_interface_view(
                            payload,
                            path="/admin",
                            current_tenant_id=tenant_a,
                            now=now,
                        )
                        should_allow = (
                            org_status == "active"
                            and role in {"owner", "admin"}
                            and session_status == "active"
                            and has_admin_scope
                            and org_matches
                        )
                        if should_allow:
                            allowed_count += 1
                            assert doc["access"]["status"] == "authorized"
                            assert doc["access"]["http_status"] == 200
                            assert doc["access"]["fetch_executed"] is True
                            assert doc["content"]["management_status"] is not None
                            assert doc["content"]["queue_diagnostics"] is not None
                        else:
                            denied_count += 1
                            assert doc["access"]["status"] == "denied"
                            assert doc["access"]["http_status"] in {401, 403}
                            assert doc["access"]["fetch_executed"] is False
                            assert doc["content"]["state"] == "denied"
                            assert doc["content"]["management_status"] is None
                            assert doc["content"]["queue_diagnostics"] is None
                            assert doc["content"]["reviewed_workflows"] is None

    assert allowed_count == 2
    assert denied_count == (3 * 8 * 3 * 2 * 2) - 2


def test_invariant_destructive_operations_always_out_of_scope_and_reviewed_workflows_gated() -> None:
    """All declared destructive operations are refused even for owner; reviewed workflows require approval and confirmation."""
    assert admin_mod.DESTRUCTIVE_OPERATIONS == EXPECTED_DESTRUCTIVE_OPERATIONS
    assert frozenset(admin_mod.REVIEWED_WORKFLOWS.keys()) == EXPECTED_REVIEWED_WORKFLOW_IDS
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    now = CASES_DATA["now"]

    owner_ctx = _auth_context_for(CASES_DATA, "owner", "active")
    approved_review = {
        "review_status": "approved",
        "reviewer_id": "sec_synthetic_reviewer",
        "reviewed_at": "2026-03-10T10:00:00Z",
        "ticket_ref": "SYNTH-REV-999",
    }

    for op in EXPECTED_DESTRUCTIVE_OPERATIONS:
        res = admin_mod.evaluate_workflow_action(
            owner_ctx,
            current_tenant_id=tenant_a,
            now=now,
            action_id=op,
            workflow_review=approved_review,
            confirmation=True,
        )
        assert res["allowed"] is False
        assert res["executed"] is False
        assert res["destructive"] is True
        assert res["http_status"] == 403
        assert res["code"] == "UAD_AUTH_FORBIDDEN"
        assert res["reason"] == "destructive_operation_out_of_scope"
        assert res["audit_event"] is None

    # Non-admin roles cannot execute even approved, confirmed, non-destructive workflows.
    for nonadmin_role in admin_mod.NONADMIN_ROLES:
        res = admin_mod.evaluate_workflow_action(
            _auth_context_for(CASES_DATA, nonadmin_role, "active"),
            current_tenant_id=tenant_a,
            now=now,
            action_id="reviewed_dead_letter_requeue",
            workflow_review=approved_review,
            confirmation=True,
        )
        assert res["allowed"] is False
        assert res["executed"] is False
        assert res["http_status"] == 403
        assert res["code"] == "UAD_AUTH_FORBIDDEN"
        assert res["reason"] == "nonadmin_role"
        assert res["audit_event"] is None

    # Destructive entries injected into payload reviewed_workflows are filtered out of view output.
    payload = copy.deepcopy(CASES_DATA["base_payload"])
    payload["reviewed_workflows"].append(
        {
            "workflow_id": "reviewed_dead_letter_requeue",
            "review_status": "approved",
            "reviewer_role": "security_reviewer",
            "ticket_ref": "SYNTH-REV-BAD",
            "destructive": True,
        }
    )
    payload["reviewed_workflows"].append(
        {
            "workflow_id": "delete_tenant",
            "review_status": "approved",
            "reviewer_role": "security_reviewer",
            "ticket_ref": "SYNTH-REV-DEL",
            "destructive": False,
        }
    )
    doc = admin_mod.build_admin_interface_view(
        payload,
        path="/admin/workflows",
        current_tenant_id=tenant_a,
        now=now,
    )
    rendered_wf = doc["content"]["reviewed_workflows"]
    assert rendered_wf is not None
    assert len(rendered_wf) == 2
    assert all(entry["destructive"] is False for entry in rendered_wf)
    assert all(entry["executed"] is False for entry in rendered_wf)


def test_invariant_route_plane_three_collections_and_query_boundary() -> None:
    """Routes live on private_user_device/user_data and reject private query keys or unknown values."""
    assert tuple(spec.template for spec in admin_mod.ROUTE_SPECS) == EXPECTED_ADMIN_ROUTES
    for spec in admin_mod.ROUTE_SPECS:
        assert spec.plane.value == "private_user_device"
        assert spec.collection == "user_data"
        assert spec.required_scope == "tenant:admin"
        assert spec.read_only is True

    # Additional route/query boundary validation checks.
    bad_query_paths = [
        ("/admin?unknown_key=value", admin_mod.AdminInterfaceContractError, "unknown_query_key"),
        ("/admin?section=invalid_sec", admin_mod.AdminInterfaceContractError, "invalid_section"),
        ("/admin?source_namespace=unknown_ns", admin_mod.AdminInterfaceContractError, "invalid_source_namespace"),
        ("/admin?status=unknown_status", admin_mod.AdminInterfaceContractError, "invalid_status"),
        ("/admin?sort=raw_payload", admin_mod.AdminInterfaceContractError, "invalid_sort"),
        ("/admin?order=sideways", admin_mod.AdminInterfaceContractError, "invalid_order"),
        ("/admin?page_size=abc", admin_mod.AdminInterfaceContractError, "invalid_page_size"),
        ("/admin?section=", admin_mod.AdminInterfaceContractError, "empty_query_value"),
        (
            f"/admin?section={'a' * 129}",
            admin_mod.AdminInterfaceContractError,
            "query_value_too_long",
        ),
    ]
    for path, expected_exc, expected_code in bad_query_paths:
        with pytest.raises(expected_exc) as exc_info:
            admin_mod.parse_admin_path(path)
        assert exc_info.value.code == expected_code

    # Over-length query string rejected cleanly.
    long_path = "/admin?" + "&".join(
        [
            "section=queue_diagnostics",
            "stage=dead_letter",
            "source_namespace=osquery",
            "status=dead_lettered",
            "sort=attempts_used",
            "order=asc",
            f"page_size={'1' * 500}",
        ]
    )
    with pytest.raises(admin_mod.AdminInterfaceContractError) as exc_len:
        admin_mod.parse_admin_path(long_path)
    assert exc_len.value.code == "query_too_long"

    # Control char in query value rejected with security error.
    with pytest.raises(admin_mod.AdminInterfaceSecurityError) as exc_ctrl:
        admin_mod.parse_admin_path("/admin?section=queue%00diagnostics")
    assert exc_ctrl.value.code == "query_control_char"


def test_invariant_diagnostics_redaction_lineage_and_unknown_preservation() -> None:
    """Diagnostics redact all forbidden fields, drop cross-tenant rows, and preserve unknown timestamps."""
    payload = copy.deepcopy(CASES_DATA["base_payload"])
    # Ensure every forbidden key in a diagnostic item is stripped into withheld_fields.
    extra_item = copy.deepcopy(payload["queue_diagnostics"]["items"][0])
    extra_item["diagnostic_id"] = "diag_synthetic_full_strip"
    extra_item["raw_value"] = "SYNTHETIC-RAW-VALUE-SECRET"
    extra_item["hostname"] = "synthetic-host.invalid"
    extra_item["ip"] = "198.51.100.77"
    extra_item["username"] = "example-local-user"
    extra_item["traceback"] = "Traceback (most recent call last): synthetic"
    extra_item["sql"] = "SELECT * FROM user_data"
    payload["queue_diagnostics"]["items"].append(extra_item)

    doc = admin_mod.build_admin_interface_view(
        payload,
        path="/admin/diagnostics",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    diag = doc["content"]["queue_diagnostics"]
    assert diag is not None
    assert diag["cross_tenant_items_dropped"] == 1
    assert diag["raw_payload_returned"] is False
    assert diag["redacted"] is True

    serialized = json.dumps(doc)
    for leaked in (
        "SYNTHETIC-RAW-VALUE-SECRET",
        "synthetic-host.invalid",
        "198.51.100.77",
        "example-local-user",
        "SELECT * FROM user_data",
        "SYNTHETIC-FOREIGN-TENANT-DIAGNOSTIC-MUST-NEVER-RENDER",
    ):
        assert leaked not in serialized

    for withheld in ("raw_value", "hostname", "ip", "username", "traceback", "sql"):
        assert withheld in diag["withheld_fields_summary"], withheld

    # Null observed_at stays explicit unknown and sorts last regardless of order.
    for order in ("asc", "desc"):
        sorted_doc = admin_mod.build_admin_interface_view(
            copy.deepcopy(CASES_DATA["base_payload"]),
            path=f"/admin/diagnostics?sort=observed_at&order={order}",
            current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
            now=CASES_DATA["now"],
        )
        items = sorted_doc["content"]["queue_diagnostics"]["items"]
        assert items[-1]["diagnostic_id"] == "diag_synthetic_002"
        assert items[-1]["observed_at"] is None
        assert items[-1]["observed_at_status"] == "unknown"
        assert "observed_at" in items[-1]["unverified_fields"]

    # Boundary: invalid non-dict payload / missing auth_context / invalid unverified_fields fail closed.
    with pytest.raises(admin_mod.AdminInterfaceContractError) as exc_bad_payload:
        admin_mod.build_admin_interface_view(
            [],  # type: ignore[arg-type]
            path="/admin",
            current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
            now=CASES_DATA["now"],
        )
    assert exc_bad_payload.value.code == "invalid_payload"

    bad_unverified = copy.deepcopy(CASES_DATA["base_payload"])
    bad_unverified["management_status"]["unverified_fields"] = [123]
    with pytest.raises(admin_mod.AdminInterfaceContractError) as exc_uv:
        admin_mod.build_admin_interface_view(
            bad_unverified,
            path="/admin",
            current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
            now=CASES_DATA["now"],
        )
    assert exc_uv.value.code == "invalid_unverified_fields"

    # Boundary: shell_security confirms zero private keys survive anywhere in the rendered view.
    assert shell_security.find_private_keys(doc["content"]) == []


def test_accessibility_and_wcag_semantics_across_states() -> None:
    """Verify WCAG 2.2 AA landmarks, skip link, headings, keyboard, and live-region semantics."""
    doc = admin_mod.build_admin_interface_view(
        copy.deepcopy(CASES_DATA["base_payload"]),
        path="/admin",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    a11y = doc["accessibility"]
    _assert_admin_a11y_semantics(a11y)
    assert a11y["target_size_px"] == 44
    assert a11y["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert a11y["non_color_only"] is True
    assert a11y["skip_link"]["href"] == "#main-content"
    assert a11y["skip_link"]["first_focusable"] is True
    assert [lm["role"] for lm in a11y["landmarks"]] == [
        "banner",
        "navigation",
        "main",
        "contentinfo",
    ]
    assert a11y["keyboard"] == list(shell_a11y.KEYBOARD)
    assert a11y["heading_hierarchy"][0] == {
        "level": 1,
        "id": "admin-interface-heading",
        "text": "Administrative status and diagnostics",
    }


# --- 5. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False

    assert report["exercised"] == {
        "st01_org_role_cases": len(CASES_DATA["org_role_cases"]),
        "st01_session_cases": len(CASES_DATA["session_cases"]),
        "st01_diagnostic_cases": len(CASES_DATA["diagnostic_cases"]),
        "st01_workflow_cases": len(CASES_DATA["workflow_cases"]),
        "st01_route_query_cases": len(CASES_DATA["route_query_cases"]),
        "st01_negative_controls": 47,
        "parent_t01_org_role_cases": len(PARENT_FIXTURE_DATA["org_role_cases"]),
        "parent_t01_session_cases": len(PARENT_FIXTURE_DATA["session_cases"]),
        "parent_t01_diagnostic_cases": len(PARENT_FIXTURE_DATA["diagnostic_cases"]),
        "parent_t01_workflow_cases": len(PARENT_FIXTURE_DATA["workflow_cases"]),
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
    assert {item["status"] for item in unexercised} == ALLOWED_EXPLICIT_STATUSES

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
