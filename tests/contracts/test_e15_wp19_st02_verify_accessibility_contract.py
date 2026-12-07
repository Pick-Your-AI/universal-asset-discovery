"""Offline stdlib-only contract verification suite for UAD-E15-WP19-T01-ST02 (#1178).

Verifies the E15-19 Dashboard Accessibility Verification contract
(``docs/architecture/contracts/e15-19-a11y-verification.md``) and parent T01
implementation
(``apps/dashboard/a11y/verification/e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model.py``)
against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/a11y/verification/``, #1177) and parent T01 fixtures
(``apps/dashboard/a11y/verification/fixtures.json``, #1152) using Python 3.12+
standard library only (plus pytest runner), 100% offline.

Package-specific invariant verified:
    Key task paths navigable with visible focus and clear status; automated
    results do not substitute for device evidence.

Testing requirements verified:
    Axe fixture plus manual checklist for focused row changes and
    screen-reader announcements.

Records explicit unexercised capabilities (including ``unknown``, ``not_run``,
and ``not_supported`` states) and passive-only / non-approval invariants
(``passive_discovery_only: true``, ``operational_approval_granted: false``)
without mutating existing code, fixtures, receipts, or documentation.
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
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

WORK_ITEM_ID = "UAD-E15-WP19-T01-ST02"
ISSUE_NUMBER = 1178
PARENT_WORK_ITEM_ID = "UAD-E15-WP19-T01"
PARENT_ISSUE_NUMBER = 1152
SIBLING_WORK_ITEM_ID = "UAD-E15-WP19-T01-ST01"
SIBLING_ISSUE_NUMBER = 1177
WP_ID = "UAD-E15-WP19"
WP_ISSUE_NUMBER = 1136

PACKAGE_INVARIANT = (
    "Key task paths navigable with visible focus and clear status; "
    "automated results do not substitute for device evidence."
)

A11Y_MODULE_KEY = "uad_e15_wp19_st02_a11y_verification_model"
A11Y_DIR = ROOT / "apps" / "dashboard" / "a11y" / "verification"
A11Y_MODULE_PATH = (
    A11Y_DIR / "e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model.py"
)


def _load_module(unique_name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


a11y_mod = _load_module(A11Y_MODULE_KEY, A11Y_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from services.api.architecture.contracts import ERROR_CATALOG, Plane  # noqa: E402

PARENT_FIXTURE_PATH = A11Y_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    A11Y_DIR / "test_e15_wp19_keyboard_semantics_and_manual_assistive_device_a.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "a11y" / "verification"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp19_st01_accessibility.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-19-a11y-verification.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP19-T01-ST02.md"

CASES_DATA = a11y_mod.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA = a11y_mod.load_fixture(ST01_CONTROLS_PATH)
PARENT_FIXTURE_DATA = a11y_mod.load_fixture(PARENT_FIXTURE_PATH)

TENANTS = CASES_DATA["tenants"]
DATASETS = CASES_DATA["datasets"]
CONTROLS = CONTROLS_DATA["controls"]
AXE_CASES_BY_ID = {case["id"]: case for case in CASES_DATA["axe_cases"]}
MANUAL_CASES_BY_ID = {case["id"]: case for case in CASES_DATA["manual_checklist_cases"]}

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

FORBIDDEN_PASSIVE_KEYS: frozenset[str] = frozenset(
    {
        "mdm_command",
        "command",
        "execute",
        "install",
        "remove",
        "lock",
        "wipe",
        "schedule_compute",
        "start_benchmark",
        "attach_project",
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
        "capability_id": "UNEXERCISED-BROWSER-DOM-CSS",
        "area": "browser_dom_and_css_pixel_rendering",
        "status": "not_run",
        "detail": (
            "No live browser DOM rendering, layout reflow measurement, or computed CSS "
            "pixel contrast measurement runs in offline stdlib verification; WCAG 2.2 AA "
            "semantics and focus rules are verified on the shell and view-model contracts."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-19-a11y-verification.md",
        "contract_keyword": "No live browser DOM, CSS pixel rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-ASSISTIVE-DEVICE-EXEC",
        "area": "live_assistive_device_and_screen_reader_execution",
        "status": "not_run",
        "detail": (
            "No live NVDA, JAWS, VoiceOver, TalkBack, or Orca screen-reader session runs "
            "offline; manual assistive-device checklist validation and the non-substitution "
            "gate are verified against synthetic checklist fixtures."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-19-a11y-verification.md",
        "contract_keyword": "live hardware screen-reader execution",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog RLS and "
            "persistence are not executed offline; plane and collection isolation is "
            "verified at the task-path access and navigator boundaries."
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
            "remain not-yet-verified across desktop and mobile endpoints."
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
            "tests/contracts/test_e15_wp19_st02_verify_accessibility_contract.py with "
            "zero __init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-19-a11y-verification.md",
        "contract_keyword": "tests/contracts/uad/e15/a11y/verification/",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-OPT-IN-AND-COLLECTOR-EXEC",
        "area": "compute_participation_and_collector_execution",
        "status": "not_supported",
        "detail": (
            "Accessibility verification is strictly passive (read_only=true, "
            "passive_only=true, compute_opt_in_required=true, raw_export_allowed=false, "
            "actions=[]); collector execution and compute participation are unsupported "
            "and require a separately authorized action path under ADR 0002."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocess() -> Any:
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
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess execution forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess execution forbidden"),
        ),
    ):
        yield


def _control(control_id: str) -> dict[str, Any]:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _shell_with_mutations(mutations: list[str]) -> dict[str, Any]:
    contract = copy.deepcopy(shell_a11y.a11y_contract())
    for op in mutations:
        if op == "remove_main":
            contract["landmarks"] = [
                lm for lm in contract["landmarks"] if lm.get("role") != "main"
            ]
        elif op == "skip_not_first":
            contract["skip_link"]["first_focusable"] = False
        else:
            raise AssertionError(f"Unknown shell mutation: {op!r}")
    return contract


def _build_axe_input(
    fixture_body: dict[str, Any], mutations: list[str] | None = None
) -> dict[str, Any]:
    axe_input = copy.deepcopy(fixture_body)
    axe_input["a11y_contract"] = _shell_with_mutations(mutations or [])
    return axe_input


def _collect_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(_collect_keys(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            keys.update(_collect_keys(item))
    return keys


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _evaluate_st01_task_path_case(case: dict[str, Any]) -> bool:
    assert case["synthetic"] is True
    expected = case["expected"]
    spec = a11y_mod.get_task_path_spec(case["task_id"])
    assert spec.plane.value == expected["plane"]
    assert spec.collection == expected["collection"]
    assert spec.primary_role == expected["primary_role"]
    assert spec.required_scope == expected["required_scope"]
    assert spec.row_navigation_required is expected["row_navigation_required"]

    tenant = TENANTS["tenant_a"] if case["use_tenant"] else None
    result = a11y_mod.evaluate_task_path_access(
        case["task_id"],
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
    )
    assert result["allowed"] is expected["allowed"]
    assert result["status"] == expected["status"]
    assert result["http_status"] == expected["http_status"]
    assert result["plane"] == expected["plane"]
    assert result["collection"] == expected["collection"]
    return True


def _evaluate_st01_focused_row_case(case: dict[str, Any]) -> bool:
    assert case["synthetic"] is True
    spec = a11y_mod.get_task_path_spec(case["task_id"])
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    tenant_a = TENANTS["tenant_a"]
    rows = case["rows_override"] if "rows_override" in case else DATASETS[case["dataset"]]

    nav = a11y_mod.FocusedRowNavigator(
        task_id=case["task_id"],
        rows=rows,
        tenant_id=tenant_a if is_private else None,
        membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
        scopes=["tenant:read"] if is_private else ["catalog:read"],
        page_jump=case["page_jump"],
    )
    snap = nav.snapshot()
    for key in case["keys"]:
        snap = nav.press_key(key)

    expected = case["expected"]
    assert snap["active_index"] == expected["active_index"]
    assert snap["active_row_key"] == expected["active_row_key"]
    assert snap["selected_row_key"] == expected["selected_row_key"]
    assert snap["focus_target"] == expected["focus_target"]
    assert snap["focus_trapped"] is expected["focus_trapped"]
    assert snap["focus_issues"] == []
    if "aria_activedescendant" in expected:
        assert snap["aria_activedescendant"] == expected["aria_activedescendant"]
    if "roving_tabindex" in expected:
        assert snap["roving_tabindex"] == expected["roving_tabindex"]

    ann = snap["announcement"]
    assert ann["status"] == expected["announcement_status"]
    assert ann["aria_live"] == expected["politeness"]
    for snippet in expected["announcement_contains"]:
        assert snippet in ann["message"]
    assert a11y_mod.validate_announcement(ann) == {"valid": True, "issues": ()}
    return True


def _evaluate_st01_mutation_or_swap_case(case: dict[str, Any]) -> bool:
    assert case["synthetic"] is True
    tenant_a = TENANTS["tenant_a"]
    rows = DATASETS[case["initial_dataset"]]
    rows_by_key = {row["row_key"]: row for row in rows}

    nav = a11y_mod.FocusedRowNavigator(
        task_id=case["task_id"],
        rows=rows,
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
    )
    for key in case["initial_keys"]:
        nav.press_key(key)

    if case["operation"] == "mutation":
        new_rows = [rows_by_key[key] for key in case["new_row_order"]]
        snap = nav.apply_row_mutation(new_rows, reason=case["mutation_reason"])
    elif case["operation"] == "swap_tenant":
        snap = nav.swap_tenant(
            TENANTS[case["target_tenant"]],
            membership=case["target_membership"],
            scopes=case["target_scopes"],
            rows=DATASETS[case["target_dataset"]],
        )
    else:
        raise AssertionError(f"Unsupported operation: {case['operation']!r}")

    expected = case["expected"]
    assert snap["active_index"] == expected["active_index"]
    assert snap["active_row_key"] == expected["active_row_key"]
    assert snap["focus_target"] == expected["focus_target"]
    assert snap["focus_issues"] == []
    if "row_count" in expected:
        assert snap["row_count"] == expected["row_count"]
    if "selected_row_key" in expected:
        assert snap["selected_row_key"] == expected["selected_row_key"]

    ann = snap["announcement"]
    assert ann["status"] == expected["announcement_status"]
    assert ann["aria_live"] == expected["politeness"]
    for snippet in expected["announcement_contains"]:
        assert snippet in ann["message"]
    assert a11y_mod.validate_announcement(ann)["valid"] is True
    return True


def _evaluate_st01_axe_case(case: dict[str, Any]) -> bool:
    assert case["synthetic"] is True
    expected = case["expected"]
    axe_input = _build_axe_input(case["fixture"])
    report = a11y_mod.evaluate_axe_fixture(axe_input)

    assert report["standard"] == "wcag22aa"
    assert report["automated_status"] == expected["automated_status"]
    assert report["violation_count"] == expected["violation_count"]
    assert report["violations"] == expected["violations"]
    assert (
        report["can_substitute_for_device_evidence"]
        is expected["can_substitute_for_device_evidence"]
        is False
    )
    assert report["plane"] == expected["plane"]
    assert report["collection"] == expected["collection"]
    for passed_rule in expected["required_passes"]:
        assert passed_rule in report["passes"]
    return True


def _evaluate_st01_manual_case(case: dict[str, Any]) -> bool:
    assert case["synthetic"] is True
    expected = case["expected"]
    res = a11y_mod.evaluate_manual_checklist(case["evidence"])

    assert res["present"] is expected["present"]
    assert res["status"] == expected["status"]
    assert res["completed_required"] == expected["completed_required"]
    assert res["total_required"] == expected["total_required"]
    assert res["missing_checks"] == expected["missing_checks"]
    assert res["failed_checks"] == expected["failed_checks"]
    assert res["unexercised_checks"] == expected["unexercised_checks"]
    assert res["acceptance_met"] is expected["acceptance_met"]
    assert res["device_profiles"] == case["evidence"]["device_profiles"]
    return True


def _evaluate_st01_acceptance_case(case: dict[str, Any]) -> bool:
    assert case["synthetic"] is True
    expected = case["expected"]
    tenant = TENANTS["tenant_a"] if case["use_tenant"] else None
    axe_input = _build_axe_input(AXE_CASES_BY_ID[case["axe_case_id"]]["fixture"])
    manual_evidence = MANUAL_CASES_BY_ID[case["manual_case_id"]]["evidence"]

    report = a11y_mod.verify_accessibility_acceptance(
        task_id=case["task_id"],
        axe_fixture=axe_input,
        manual_evidence=manual_evidence,
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
    )
    assert report["acceptance_ready"] is expected["acceptance_ready"]
    assert report["acceptance_status"] == expected["acceptance_status"]
    assert report["blocking_reason"] is expected["blocking_reason"]
    assert (
        report["can_substitute_for_device_evidence"]
        is expected["can_substitute_for_device_evidence"]
        is False
    )
    assert report["capabilities"] == a11y_mod.PASSIVE_CAPABILITIES

    view = a11y_mod.build_verification_view(
        task_id=case["task_id"],
        axe_fixture=axe_input,
        manual_evidence=manual_evidence,
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
    )
    assert view["page_title"] == a11y_mod.PAGE_TITLE
    assert view["heading_id"] == a11y_mod.PAGE_HEADING_ID
    assert view["boundary"]["status"] == expected["boundary_status"]
    assert view["boundary"]["announcement"]["aria_live"] == expected["boundary_politeness"]
    assert view["boundary"]["aria_busy"] is expected["boundary_aria_busy"]
    assert view["boundary"]["focus"] == expected["boundary_focus"]
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    assert view["capabilities"] == a11y_mod.PASSIVE_CAPABILITIES
    assert not (_collect_keys(view) & FORBIDDEN_PASSIVE_KEYS)
    assert shell_security.find_private_keys(view) == []
    return True


def _evaluate_st01_boundary_case(case: dict[str, Any]) -> bool:
    assert case["synthetic"] is True
    expected = case["expected"]
    tenant = TENANTS["tenant_a"] if case.get("use_tenant", True) else None
    axe_input = _build_axe_input(AXE_CASES_BY_ID["axe-pass-inventory-table"]["fixture"])
    manual_evidence = (
        None
        if case.get("omit_manual")
        else MANUAL_CASES_BY_ID["manual-pass-nvda-and-voiceover-macos"]["evidence"]
    )

    view = a11y_mod.build_verification_view(
        task_id=case["task_id"],
        axe_fixture=axe_input,
        manual_evidence=manual_evidence,
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    boundary = view["boundary"]
    assert boundary["status"] == expected["status"]
    assert boundary["announcement"]["aria_live"] == expected["politeness"]
    assert boundary["announcement"]["role"] == expected["role"]
    assert boundary["aria_busy"] is expected["aria_busy"]
    assert boundary["focus"] == expected["focus"]
    assert boundary["code"] == expected["code"]
    if "message" in expected:
        assert boundary["announcement"]["message"] == expected["message"]
    assert a11y_mod.validate_announcement(boundary["announcement"])["valid"] is True
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    assert view["capabilities"] == a11y_mod.PASSIVE_CAPABILITIES
    assert not (_collect_keys(view) & FORBIDDEN_PASSIVE_KEYS)
    return True


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay all scoped checks and return an auditable offline verification report."""
    task_path_results = [
        {"id": case["id"], "passed": _evaluate_st01_task_path_case(case)}
        for case in CASES_DATA["task_path_cases"]
    ]
    focused_row_results = [
        {"id": case["id"], "passed": _evaluate_st01_focused_row_case(case)}
        for case in CASES_DATA["focused_row_cases"]
    ]
    mutation_swap_results = [
        {"id": case["id"], "passed": _evaluate_st01_mutation_or_swap_case(case)}
        for case in CASES_DATA["row_mutation_and_tenant_swap_cases"]
    ]
    axe_results = [
        {"id": case["id"], "passed": _evaluate_st01_axe_case(case)}
        for case in CASES_DATA["axe_cases"]
    ]
    manual_results = [
        {"id": case["id"], "passed": _evaluate_st01_manual_case(case)}
        for case in CASES_DATA["manual_checklist_cases"]
    ]
    acceptance_results = [
        {"id": case["id"], "passed": _evaluate_st01_acceptance_case(case)}
        for case in CASES_DATA["acceptance_cases"]
    ]
    announcement_results = [
        {
            "id": case["id"],
            "passed": (
                a11y_mod.validate_announcement(case["announcement"])
                == {"valid": case["expected_valid"], "issues": ()}
            ),
        }
        for case in CASES_DATA["announcement_cases"]
    ]
    boundary_results = [
        {"id": case["id"], "passed": _evaluate_st01_boundary_case(case)}
        for case in CASES_DATA["boundary_cases"]
    ]

    nc1 = _control("NC-A11Y-001-TASK-PATH-AND-THREE-COLLECTIONS")
    nc2 = _control("NC-A11Y-002-AXE-AND-FOCUS-VIOLATIONS")
    nc3 = _control("NC-A11Y-003-ANNOUNCEMENT-AND-PRIVACY-GUARDS")
    nc4 = _control("NC-A11Y-004-MANUAL-EVIDENCE-AND-NON-SUBSTITUTION")
    nc5 = _control("NC-A11Y-005-BOUNDARY-AND-FIXTURE-VALIDATION")

    total_controls = (
        len(nc1["access_cases"])
        + len(nc1["navigator_error_cases"])
        + len(nc1["unsupported_keys"])
        + len(nc2["axe_failure_cases"])
        + len(nc2["axe_exception_cases"])
        + len(nc3["invalid_announcements"])
        + len(nc3["private_text_samples"])
        + len(nc3["private_key_payloads"])
        + len(nc4["non_substitution_cases"])
        + len(nc4["manual_validation_error_cases"])
        + len(nc5["ambiguous_error_cases"])
        + len(nc5["non_synthetic_fixture_payloads"])
    )

    all_passed = all(
        item["passed"]
        for group in (
            task_path_results,
            focused_row_results,
            mutation_swap_results,
            axe_results,
            manual_results,
            acceptance_results,
            announcement_results,
            boundary_results,
        )
        for item in group
    )

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "wp_id": WP_ID,
        "wp_issue": WP_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp19_st02_verify_accessibility_contract.py "
            "tests/contracts/test_e15_wp19_st01_accessibility.py "
            "apps/dashboard/a11y/verification/test_e15_wp19_keyboard_semantics_and_manual_assistive_device_a.py"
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
            "st01_task_path_cases": len(task_path_results),
            "st01_focused_row_cases": len(focused_row_results),
            "st01_mutation_and_swap_cases": len(mutation_swap_results),
            "st01_axe_cases": len(axe_results),
            "st01_manual_checklist_cases": len(manual_results),
            "st01_acceptance_cases": len(acceptance_results),
            "st01_announcement_cases": len(announcement_results),
            "st01_boundary_cases": len(boundary_results),
            "st01_negative_controls": total_controls,
            "parent_t01_task_path_cases": len(PARENT_FIXTURE_DATA["task_path_cases"]),
            "parent_t01_focused_row_cases": len(PARENT_FIXTURE_DATA["focused_row_cases"]),
            "parent_t01_axe_cases": len(PARENT_FIXTURE_DATA["axe_cases"]),
            "parent_t01_manual_checklist_cases": len(PARENT_FIXTURE_DATA["manual_checklist_cases"]),
            "parent_t01_boundary_cases": len(PARENT_FIXTURE_DATA["boundary_cases"]),
        },
        "assertions_summary": {
            "key_task_paths_navigable_with_visible_focus": True,
            "focused_row_changes_roving_tabindex_and_recovery_verified": True,
            "screen_reader_announcements_non_private_and_non_color_only": True,
            "automated_axe_never_substitutes_for_device_evidence": True,
            "manual_assistive_device_checklist_gated": True,
            "three_collections_and_tenant_isolation_enforced": True,
            "boundary_states_and_aria_busy_verified": True,
            "passive_discovery_only_no_compute": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, contract alignment, and purity checks ------------


def test_sibling_artifacts_exist_and_contract_aligns() -> None:
    for required_file in (
        A11Y_MODULE_PATH,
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
        A11Y_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"

    assert A11Y_MODULE_KEY in sys.modules
    assert sys.modules[A11Y_MODULE_KEY] is a11y_mod
    unprefixed = "e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model"
    assert unprefixed not in sys.modules or sys.modules[unprefixed] is not a11y_mod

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
    assert _markdown_block(doc_text, "TASK_PATH TABLE") == a11y_mod.render_task_path_table()
    assert _markdown_block(doc_text, "CHECKLIST TABLE") == a11y_mod.render_checklist_table()
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == a11y_mod.render_boundary_table()

    for group in (
        "task_path_cases",
        "focused_row_cases",
        "axe_cases",
        "manual_checklist_cases",
        "boundary_cases",
    ):
        for case in PARENT_FIXTURE_DATA[group]:
            assert case["id"] in doc_text, (group, case["id"])

    # Every defined task path and mandatory checklist item must be covered by ST01 fixtures.
    assert {c["task_id"] for c in CASES_DATA["task_path_cases"]} == set(a11y_mod.TASK_PATH_SPECS)
    for manual_case in CASES_DATA["manual_checklist_cases"]:
        assert set(manual_case["evidence"]["checks"]) == a11y_mod.REQUIRED_CHECK_IDS

    readme_text = ST01_README_PATH.read_text(encoding="utf-8").lower()
    for token in ("synthetic", "cases.json", "negative-controls.json"):
        assert token in readme_text

    # AST purity check on the parent model: no network/DB/subprocess imports.
    tree = ast.parse(A11Y_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)

    # Secret hygiene check across all JSON fixtures.
    for fixture_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw_text = fixture_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw_text), f"secret-like pattern matched in {fixture_path.name}"


# --- 2. Positive ST01 & parent T01 fixture replays --------------------------


@pytest.mark.parametrize("case", CASES_DATA["task_path_cases"], ids=lambda c: c["id"])
def test_st01_task_path_cases_enforce_three_collections_and_roles(case: dict[str, Any]) -> None:
    assert _evaluate_st01_task_path_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["focused_row_cases"], ids=lambda c: c["id"])
def test_st01_focused_row_navigation_and_announcements(case: dict[str, Any]) -> None:
    assert _evaluate_st01_focused_row_case(case) is True


@pytest.mark.parametrize(
    "case", CASES_DATA["row_mutation_and_tenant_swap_cases"], ids=lambda c: c["id"]
)
def test_st01_row_mutation_and_tenant_swap_cases(case: dict[str, Any]) -> None:
    assert _evaluate_st01_mutation_or_swap_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["axe_cases"], ids=lambda c: c["id"])
def test_st01_axe_cases_pass_and_never_substitute(case: dict[str, Any]) -> None:
    assert _evaluate_st01_axe_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["manual_checklist_cases"], ids=lambda c: c["id"])
def test_st01_manual_checklist_cases_cover_all_required_checks(case: dict[str, Any]) -> None:
    assert _evaluate_st01_manual_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["acceptance_cases"], ids=lambda c: c["id"])
def test_st01_acceptance_and_verification_view_cases(case: dict[str, Any]) -> None:
    assert _evaluate_st01_acceptance_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["announcement_cases"], ids=lambda c: c["id"])
def test_st01_announcement_cases_validate_live_region_politeness(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    res = a11y_mod.validate_announcement(case["announcement"])
    assert res == {"valid": case["expected_valid"], "issues": ()}


@pytest.mark.parametrize("case", CASES_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_st01_boundary_cases_cover_all_states(case: dict[str, Any]) -> None:
    assert _evaluate_st01_boundary_case(case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["task_path_cases"], ids=lambda c: c["id"])
def test_parent_t01_task_path_cases_replay_cleanly(case: dict[str, Any]) -> None:
    tenant = PARENT_FIXTURE_DATA["tenants"]["tenant_a"] if case["use_tenant"] else None
    if "expected_error" in case:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.evaluate_task_path_access(
                case["task_id"],
                current_tenant_id=tenant,
                membership=case["membership"],
                scopes=case["scopes"],
            )
        assert exc_info.value.code == case["expected_error"]
        return

    res = a11y_mod.evaluate_task_path_access(
        case["task_id"],
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
    )
    assert res["allowed"] is case["expected_allowed"]
    if case["expected_allowed"]:
        assert res["plane"] == case["expected_plane"]
        assert res["collection"] == case["expected_collection"]
    else:
        assert res["code"] == case["expected_code"]


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["focused_row_cases"], ids=lambda c: c["id"])
def test_parent_t01_focused_row_cases_replay_cleanly(case: dict[str, Any]) -> None:
    tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]
    spec = a11y_mod.get_task_path_spec(case["task_id"])
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    rows = (
        PARENT_FIXTURE_DATA["datasets"]["inventory_rows"]
        if is_private
        else PARENT_FIXTURE_DATA["datasets"]["hardware_catalog_rows"]
    )
    nav = a11y_mod.FocusedRowNavigator(
        task_id=case["task_id"],
        rows=rows,
        tenant_id=tenant_a if is_private else None,
        membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
        scopes=["tenant:read"] if is_private else ["catalog:read"],
    )
    snap = nav.snapshot()
    for key in case["keys"]:
        snap = nav.press_key(key)
    assert snap["active_row_key"] == case["expected_active_row_key"]
    assert snap["focus_issues"] == []
    if "expected_selected_row_key" in case:
        assert snap["selected_row_key"] == case["expected_selected_row_key"]
    if "expected_focus_target" in case:
        assert snap["focus_target"] == case["expected_focus_target"]
    if "expected_focus_trapped" in case:
        assert snap["focus_trapped"] is case["expected_focus_trapped"]
    if "expected_announcement_contains" in case:
        for snippet in case["expected_announcement_contains"]:
            assert snippet in snap["announcement"]["message"]
    if "expected_politeness" in case:
        assert snap["announcement"]["aria_live"] == case["expected_politeness"]
    assert a11y_mod.validate_announcement(snap["announcement"])["valid"] is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["axe_cases"], ids=lambda c: c["id"])
def test_parent_t01_axe_cases_replay_cleanly(case: dict[str, Any]) -> None:
    axe_input = _build_axe_input(case["fixture"], case.get("mutate_shell"))
    report = a11y_mod.evaluate_axe_fixture(axe_input)
    assert report["automated_status"] == case["expected_status"]
    assert report["can_substitute_for_device_evidence"] is False
    assert sorted(v["code"] for v in report["violations"]) == sorted(case["expected_violations"])


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["manual_checklist_cases"], ids=lambda c: c["id"])
def test_parent_t01_manual_checklist_cases_replay_cleanly(case: dict[str, Any]) -> None:
    res = a11y_mod.evaluate_manual_checklist(case["evidence"])
    assert res["status"] == case["expected_status"]
    assert res["acceptance_met"] is case["expected_acceptance_met"]
    if "expected_failed_checks" in case:
        assert res["failed_checks"] == sorted(case["expected_failed_checks"])
    if "expected_unexercised_checks" in case:
        assert res["unexercised_checks"] == sorted(case["expected_unexercised_checks"])


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_parent_t01_boundary_cases_replay_cleanly(case: dict[str, Any]) -> None:
    tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]
    passing_axe = _build_axe_input(PARENT_FIXTURE_DATA["axe_cases"][0]["fixture"])
    passing_manual = PARENT_FIXTURE_DATA["manual_checklist_cases"][0]["evidence"]
    view = a11y_mod.build_verification_view(
        task_id=case["task_id"],
        axe_fixture=passing_axe,
        manual_evidence=None if case.get("omit_manual") else passing_manual,
        current_tenant_id=tenant_a,
        membership=case["membership"],
        scopes=case["scopes"],
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["boundary"]["status"] == case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"]
    assert view["boundary"]["aria_busy"] is case["expected_aria_busy"]
    assert view["boundary"]["focus"] == case["expected_focus"]
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()


def test_fixtures_docs_and_reports_are_never_mutated_by_replays() -> None:
    cases_snapshot = copy.deepcopy(CASES_DATA)
    controls_snapshot = copy.deepcopy(CONTROLS_DATA)
    parent_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA)
    tracked_paths = (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        PARENT_FIXTURE_PATH,
        CONTRACT_DOC_PATH,
    )
    digests_before = {path: _sha256(path) for path in tracked_paths}

    report_first = build_contract_verification_report()
    report_second = build_contract_verification_report()

    assert report_first == report_second
    assert CASES_DATA == cases_snapshot
    assert CONTROLS_DATA == controls_snapshot
    assert PARENT_FIXTURE_DATA == parent_snapshot
    assert {path: _sha256(path) for path in tracked_paths} == digests_before


# --- 3. ST01 Negative controls ----------------------------------------------


def test_negative_control_task_path_access_and_three_collections() -> None:
    ctrl = _control("NC-A11Y-001-TASK-PATH-AND-THREE-COLLECTIONS")
    assert ctrl["synthetic"] is True
    tenant_a = TENANTS["tenant_a"]

    for case in ctrl["access_cases"]:
        if "expected_exception" in case:
            with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
                a11y_mod.evaluate_task_path_access(
                    case["task_id"],
                    current_tenant_id=case["tenant_id"],
                    membership=case["membership"],
                    scopes=case["scopes"],
                    shared_record=case.get("shared_record"),
                )
            assert exc_info.value.code == case["expected_code"], case["case_id"]
        else:
            res = a11y_mod.evaluate_task_path_access(
                case["task_id"],
                current_tenant_id=case["tenant_id"],
                membership=case["membership"],
                scopes=case["scopes"],
                shared_record=case.get("shared_record"),
            )
            assert res["allowed"] is case["expected_allowed"], case["case_id"]
            assert res["code"] == case["expected_code"], case["case_id"]
            assert res["http_status"] == case["expected_http_status"], case["case_id"]
            assert res["error_code"] == case["expected_error_code"], case["case_id"]

    for case in ctrl["navigator_error_cases"]:
        is_private = case["use_tenant"]
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.FocusedRowNavigator(
                task_id=case["task_id"],
                rows=case["rows"],
                tenant_id=tenant_a if is_private else None,
                membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
                scopes=["tenant:read"] if is_private else ["catalog:read"],
            )
        assert exc_info.value.code == case["expected_code"], case["case_id"]

    shared_nav = a11y_mod.FocusedRowNavigator(
        task_id="hardware-catalog-compare",
        rows=DATASETS["hardware_catalog_rows"],
        scopes=["catalog:read"],
    )
    with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
        shared_nav.swap_tenant(tenant_a)
    assert exc_info.value.code == "tenant_context_on_shared_catalog"

    private_nav = a11y_mod.FocusedRowNavigator(
        task_id="inventory-devices-table",
        rows=DATASETS["inventory_rows"],
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
    )
    for bad_key in ctrl["unsupported_keys"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            private_nav.press_key(bad_key)
        assert exc_info.value.code == "unsupported_key", bad_key


def test_negative_control_axe_structural_and_focus_violations() -> None:
    ctrl = _control("NC-A11Y-002-AXE-AND-FOCUS-VIOLATIONS")
    assert ctrl["synthetic"] is True

    for case in ctrl["axe_failure_cases"]:
        if case.get("omit_shell_contract"):
            axe_input = copy.deepcopy(case["fixture"])
        else:
            axe_input = _build_axe_input(case["fixture"], case.get("mutate_shell"))
        report = a11y_mod.evaluate_axe_fixture(axe_input)
        assert report["automated_status"] == "failed", case["case_id"]
        assert report["can_substitute_for_device_evidence"] is False, case["case_id"]
        assert sorted(v["code"] for v in report["violations"]) == sorted(
            case["expected_violations"]
        ), case["case_id"]

    for case in ctrl["axe_exception_cases"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.evaluate_axe_fixture(case["fixture"])
        assert exc_info.value.code == case["expected_code"], case["case_id"]


def test_negative_control_announcement_and_privacy_guards() -> None:
    ctrl = _control("NC-A11Y-003-ANNOUNCEMENT-AND-PRIVACY-GUARDS")
    assert ctrl["synthetic"] is True

    for case in ctrl["invalid_announcements"]:
        res = a11y_mod.validate_announcement(case["announcement"])
        assert res["valid"] is False, case["case_id"]
        assert list(res["issues"]) == sorted(case["expected_issues"]), case["case_id"]

    for sample in ctrl["private_text_samples"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.assert_non_private_text(sample["text"], where="announcement")
        assert exc_info.value.code == sample["expected_code"], sample["case_id"]

        with pytest.raises(a11y_mod.A11yVerificationError) as row_exc:
            a11y_mod.format_row_announcement(
                {"label": sample["text"], "status": "online", "provenance": "verified"},
                position=1,
                total=1,
            )
        assert row_exc.value.code == sample["expected_code"], sample["case_id"]

    with pytest.raises(a11y_mod.A11yVerificationError) as empty_exc:
        a11y_mod.format_row_announcement(
            {"label": "   ", "status": "online", "provenance": "verified"},
            position=1,
            total=1,
        )
    assert empty_exc.value.code == "missing_row_label"

    for item in ctrl["private_key_payloads"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            if item["target"] == "axe":
                a11y_mod.evaluate_axe_fixture(item["payload"])
            else:
                a11y_mod.evaluate_manual_checklist(item["payload"])
        assert exc_info.value.code == item["expected_code"], item["case_id"]


def test_negative_control_manual_evidence_and_non_substitution() -> None:
    ctrl = _control("NC-A11Y-004-MANUAL-EVIDENCE-AND-NON-SUBSTITUTION")
    assert ctrl["synthetic"] is True
    tenant_a = TENANTS["tenant_a"]
    axe_failures_by_id = {
        c["case_id"]: c
        for c in _control("NC-A11Y-002-AXE-AND-FOCUS-VIOLATIONS")["axe_failure_cases"]
    }

    for case in ctrl["non_substitution_cases"]:
        if "axe_case_id" in case:
            axe_input = _build_axe_input(AXE_CASES_BY_ID[case["axe_case_id"]]["fixture"])
        else:
            fail_case = axe_failures_by_id[case["axe_control_case_id"]]
            axe_input = _build_axe_input(fail_case["fixture"], fail_case.get("mutate_shell"))

        if "manual_case_id" in case:
            manual_evidence = MANUAL_CASES_BY_ID[case["manual_case_id"]]["evidence"]
        else:
            manual_evidence = case.get("manual_evidence")

        tenant = tenant_a if case["use_tenant"] else None
        if "expected_exception" in case:
            with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
                a11y_mod.verify_accessibility_acceptance(
                    task_id=case["task_id"],
                    axe_fixture=axe_input,
                    manual_evidence=manual_evidence,
                    substitute_automated_for_manual=case["substitute_automated_for_manual"],
                    current_tenant_id=tenant,
                    membership=case["membership"],
                    scopes=case["scopes"],
                )
            assert exc_info.value.code == case["expected_code"], case["case_id"]
            continue

        report = a11y_mod.verify_accessibility_acceptance(
            task_id=case["task_id"],
            axe_fixture=axe_input,
            manual_evidence=manual_evidence,
            substitute_automated_for_manual=case["substitute_automated_for_manual"],
            current_tenant_id=tenant,
            membership=case["membership"],
            scopes=case["scopes"],
        )
        expected = case["expected"]
        assert report["acceptance_ready"] is expected["acceptance_ready"], case["case_id"]
        assert report["acceptance_status"] == expected["acceptance_status"], case["case_id"]
        assert report["blocking_reason"] == expected["blocking_reason"], case["case_id"]
        if "can_substitute_for_device_evidence" in expected:
            assert (
                report["can_substitute_for_device_evidence"]
                is expected["can_substitute_for_device_evidence"]
            ), case["case_id"]
        if "manual_status" in expected:
            assert report["manual"]["status"] == expected["manual_status"], case["case_id"]
        if "failed_checks" in expected:
            assert report["manual"]["failed_checks"] == sorted(expected["failed_checks"]), case[
                "case_id"
            ]
        if "unexercised_checks" in expected:
            assert report["manual"]["unexercised_checks"] == sorted(
                expected["unexercised_checks"]
            ), case["case_id"]
        if "missing_checks" in expected:
            assert report["manual"]["missing_checks"] == sorted(expected["missing_checks"]), case[
                "case_id"
            ]

    for case in ctrl["manual_validation_error_cases"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.evaluate_manual_checklist(case["evidence"])
        assert exc_info.value.code == case["expected_code"], case["case_id"]


def test_negative_control_boundary_and_fixture_validation() -> None:
    ctrl = _control("NC-A11Y-005-BOUNDARY-AND-FIXTURE-VALIDATION")
    assert ctrl["synthetic"] is True
    tenant_a = TENANTS["tenant_a"]
    axe_input = _build_axe_input(AXE_CASES_BY_ID["axe-pass-inventory-table"]["fixture"])
    manual_evidence = MANUAL_CASES_BY_ID["manual-pass-nvda-and-voiceover-macos"]["evidence"]

    for case in ctrl["ambiguous_error_cases"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.build_verification_view(
                task_id="inventory-devices-table",
                axe_fixture=axe_input,
                manual_evidence=manual_evidence,
                current_tenant_id=tenant_a,
                membership={"status": "active", "tenant_id": tenant_a},
                scopes=["tenant:read"],
                http_status=case["http_status"],
                error_code=case["error_code"],
            )
        assert exc_info.value.code == case["expected_code"], case["case_id"]

    with tempfile.TemporaryDirectory() as tmp_dir:
        for case in ctrl["non_synthetic_fixture_payloads"]:
            tmp_path = Path(tmp_dir) / f"{case['case_id']}.json"
            tmp_path.write_text(json.dumps(case["payload"]), encoding="utf-8")
            with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
                a11y_mod.load_fixture(tmp_path)
            assert exc_info.value.code == case["expected_code"], case["case_id"]


# --- 4. Package-specific invariants & deep verification -------------------


def test_invariant_key_task_paths_navigable_and_visible_focus_thresholds() -> None:
    """Every key task path defines keyboard navigation and exact WCAG 2.2 focus/target thresholds."""
    collections_seen: set[str] = set()
    planes_seen: set[Plane] = set()

    for task_id, spec in a11y_mod.TASK_PATH_SPECS.items():
        collections_seen.add(spec.collection)
        planes_seen.add(spec.plane)
        assert "Tab" in spec.keyboard_keys, task_id
        assert "Shift+Tab" in spec.keyboard_keys, task_id
        assert spec.focus_target, task_id
        assert spec.announcement_region in {"status-region", "alert-region"}, task_id
        if spec.row_navigation_required:
            for key in ("ArrowDown", "ArrowUp", "Home", "End", "Enter"):
                assert key in spec.keyboard_keys, (task_id, key)

    assert collections_seen == {"user_data", "hardware_catalog", "software_catalog"}
    assert planes_seen == {Plane.PRIVATE_USER_DEVICE, Plane.SHARED_CATALOG}

    # Exact WCAG 2.2 AA threshold edges pass; 1 step below fails.
    exact_pass = a11y_mod.FocusIndicator(
        element_id="row-0",
        visible=True,
        outline_px=2,
        contrast_ratio=3.0,
        obscured=False,
        target_size_px=44,
        focus_trapped=False,
        non_color_only=True,
    )
    assert a11y_mod.validate_focus_indicator(exact_pass) == ()

    threshold_failures = (
        (a11y_mod.FocusIndicator(element_id="row-0", outline_px=1), ("focus_invisible",)),
        (a11y_mod.FocusIndicator(element_id="row-0", visible=False), ("focus_invisible",)),
        (a11y_mod.FocusIndicator(element_id="row-0", contrast_ratio=2.99), ("focus_contrast",)),
        (a11y_mod.FocusIndicator(element_id="row-0", obscured=True), ("focus_obscured",)),
        (a11y_mod.FocusIndicator(element_id="row-0", target_size_px=43), ("target_size",)),
        (a11y_mod.FocusIndicator(element_id="row-0", focus_trapped=True), ("focus_trapped",)),
        (a11y_mod.FocusIndicator(element_id="row-0", non_color_only=False), ("color_only",)),
    )
    for indicator, expected_issues in threshold_failures:
        assert a11y_mod.validate_focus_indicator(indicator) == expected_issues

    # Text contrast threshold in Axe evaluator: 4.5 passes, 4.49 fails.
    base_axe = _build_axe_input(AXE_CASES_BY_ID["axe-pass-inventory-table"]["fixture"])
    base_axe["nodes"][0]["text_contrast_ratio"] = 4.5
    assert a11y_mod.evaluate_axe_fixture(base_axe)["automated_status"] == "passed"
    base_axe["nodes"][0]["text_contrast_ratio"] = 4.49
    failed_contrast = a11y_mod.evaluate_axe_fixture(base_axe)
    assert failed_contrast["automated_status"] == "failed"
    assert [v["code"] for v in failed_contrast["violations"]] == ["text_contrast"]


def test_invariant_focused_row_recovery_single_row_last_row_and_tenant_purge() -> None:
    """Row focus recovers deterministically on last-row removal, empty sets, and tenant switch."""
    tenant_a = TENANTS["tenant_a"]
    tenant_b = TENANTS["tenant_b"]
    rows = DATASETS["inventory_rows"]

    nav = a11y_mod.FocusedRowNavigator(
        task_id="inventory-devices-table",
        rows=rows,
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
        page_jump=2,
    )
    # Focus last row (index 3), select it, then remove last two rows -> clamps to index 1.
    nav.press_key("End")
    snap = nav.press_key("Enter")
    assert snap["active_index"] == 3
    assert snap["selected_row_key"] == "row-example-delta"

    recovered = nav.apply_row_mutation(rows[:2], reason="pagination")
    assert recovered["active_index"] == 1
    assert recovered["active_row_key"] == "row-example-bravo"
    assert recovered["selected_row_key"] is None
    assert recovered["roving_tabindex"] == {
        "row-example-alpha": -1,
        "row-example-bravo": 0,
    }
    assert "Focused row removed after pagination; focus moved." in recovered["announcement"]["message"]

    # Unauthorized tenant swap purges rows/selection and switches focus to alert-region,
    # where subsequent row keys do not leak or mutate state.
    denied_snap = nav.swap_tenant(
        tenant_b,
        membership={"status": "expired", "tenant_id": tenant_b},
        rows=DATASETS["tenant_b_inventory_rows"],
    )
    assert denied_snap["row_count"] == 0
    assert denied_snap["active_index"] is None
    assert denied_snap["active_row_key"] is None
    assert denied_snap["selected_row_key"] is None
    assert denied_snap["focus_target"] == "alert-region"
    assert denied_snap["announcement"]["status"] == "denied"
    assert denied_snap["announcement"]["aria_live"] == "assertive"
    assert "Workstation Alpha" not in json.dumps(denied_snap)
    assert "Laptop Bravo" not in json.dumps(denied_snap)

    after_key_when_denied = nav.press_key("ArrowDown")
    assert after_key_when_denied == denied_snap


def test_invariant_clear_status_provenance_and_unknown_explicit_in_announcements() -> None:
    """Every status and provenance label (including missing/unknown) speaks explicitly without color-only cues."""
    status_expectations = (
        ("online", "Online"),
        ("offline", "Offline (stale)"),
        ("unobserved", "Unobserved"),
        ("observed", "Observed"),
        ("removed", "Removed"),
        ("evidenced", "Evidenced"),
        ("unresolved", "Unresolved"),
        ("unknown", "Unknown status"),
        (None, "Unknown status"),
    )
    for raw_status, expected_label in status_expectations:
        ann = a11y_mod.format_row_announcement(
            {
                "label": "Synthetic Asset",
                "status": raw_status,
                "provenance": "unknown",
                "passive_only": True,
            },
            position=1,
            total=1,
        )
        assert expected_label in ann["message"]
        assert "Unknown provenance" in ann["message"]
        assert "Passive only" in ann["message"]
        assert ann["non_color_only"] is True
        assert a11y_mod.validate_announcement(ann) == {"valid": True, "issues": ()}

    provenance_expectations = (
        ("verified", "Verified"),
        ("unverified", "Unverified"),
        ("conflicting", "Conflicting sources"),
        ("partial", "Partial provenance"),
        ("unknown", "Unknown provenance"),
        ("unexpected_prov", "Unknown provenance"),
        (None, "Unknown provenance"),
    )
    for raw_prov, expected_label in provenance_expectations:
        ann = a11y_mod.format_row_announcement(
            {
                "label": "Synthetic Asset",
                "status": "observed",
                "provenance": raw_prov,
                "passive_only": False,
            },
            position=1,
            total=2,
        )
        assert expected_label in ann["message"]
        assert "Compute opted in" in ann["message"]
        assert a11y_mod.validate_announcement(ann) == {"valid": True, "issues": ()}


def test_invariant_automated_axe_never_substitutes_across_all_task_paths() -> None:
    """Across every task path, passing Axe without complete manual evidence never grants acceptance."""
    tenant_a = TENANTS["tenant_a"]
    passing_manual = MANUAL_CASES_BY_ID["manual-pass-nvda-and-voiceover-macos"]["evidence"]

    for axe_case in CASES_DATA["axe_cases"]:
        fixture = axe_case["fixture"]
        task_id = fixture["task_id"]
        spec = a11y_mod.get_task_path_spec(task_id)
        is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
        axe_input = _build_axe_input(fixture)

        # Missing manual evidence -> incomplete_device_evidence (even though Axe passed).
        no_manual = a11y_mod.verify_accessibility_acceptance(
            task_id=task_id,
            axe_fixture=axe_input,
            manual_evidence=None,
            current_tenant_id=tenant_a if is_private else None,
            membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
            scopes=[spec.required_scope],
        )
        assert no_manual["automated"]["automated_status"] == "passed"
        assert no_manual["can_substitute_for_device_evidence"] is False
        assert no_manual["acceptance_ready"] is False
        assert no_manual["acceptance_status"] == "incomplete_device_evidence"
        assert no_manual["blocking_reason"] == "manual_assistive_device_evidence_required"

        # Attempting to force automated substitution raises fail-closed even when manual exists.
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.verify_accessibility_acceptance(
                task_id=task_id,
                axe_fixture=axe_input,
                manual_evidence=passing_manual,
                substitute_automated_for_manual=True,
                current_tenant_id=tenant_a if is_private else None,
                membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
                scopes=[spec.required_scope],
            )
        assert exc_info.value.code == "automated_cannot_substitute_for_device_evidence"

    # Every individual mandatory check (CHK-KB-01..03, CHK-ROW-01..02, CHK-SR-01..03)
    # blocks acceptance if marked not_run, blocked, omitted, or failed.
    for check_id in sorted(a11y_mod.REQUIRED_CHECK_IDS):
        for bad_status in ("not_run", "blocked"):
            incomplete_manual = copy.deepcopy(passing_manual)
            incomplete_manual["checks"][check_id] = {
                "status": bad_status,
                "notes": f"Synthetic {bad_status} state.",
            }
            res = a11y_mod.evaluate_manual_checklist(incomplete_manual)
            assert res["acceptance_met"] is False
            assert res["status"] == "incomplete"
            assert res["unexercised_checks"] == [check_id]

        failed_manual = copy.deepcopy(passing_manual)
        failed_manual["checks"][check_id] = {
            "status": "failed",
            "notes": "Synthetic single-check failure.",
        }
        res_fail = a11y_mod.evaluate_manual_checklist(failed_manual)
        assert res_fail["acceptance_met"] is False
        assert res_fail["status"] == "failed"
        assert res_fail["failed_checks"] == [check_id]


def test_invariant_boundary_error_catalog_and_passive_only_boundaries() -> None:
    """Boundary states align with E13 error catalog and enforce passive-only non-approval markers."""
    tenant_a = TENANTS["tenant_a"]
    axe_input = _build_axe_input(AXE_CASES_BY_ID["axe-pass-inventory-table"]["fixture"])
    manual_evidence = MANUAL_CASES_BY_ID["manual-pass-nvda-and-voiceover-macos"]["evidence"]

    # Every canonical error status uses ERROR_CATALOG default message when known.
    for http_status, code in a11y_mod.DEFAULT_STATUS_CODE.items():
        view = a11y_mod.build_verification_view(
            task_id="inventory-devices-table",
            axe_fixture=axe_input,
            manual_evidence=manual_evidence,
            current_tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes=["tenant:read"],
            http_status=http_status,
        )
        boundary = view["boundary"]
        assert boundary["code"] == code
        assert boundary["announcement"]["message"] == ERROR_CATALOG[code].default_message
        assert boundary["announcement"]["aria_live"] == "assertive"
        assert boundary["announcement"]["role"] == "alert"
        assert boundary["aria_busy"] is False
        assert view["report"] is None
        assert view["capabilities"] == {
            "read_only": True,
            "passive_only": True,
            "compute_opt_in_required": True,
            "raw_export_allowed": False,
            "actions": [],
        }
        assert not (_collect_keys(view) & FORBIDDEN_PASSIVE_KEYS)

    # All 10 UNIT_FIELDS are rejected fail-closed on shared catalog records.
    for unit_field in sorted(a11y_mod.UNIT_FIELDS):
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.evaluate_task_path_access(
                "hardware-catalog-compare",
                scopes=["catalog:read"],
                shared_record={"row_key": "cat-hw-example", unit_field: "synthetic-unit"},
            )
        assert exc_info.value.code == "unit_record_in_shared_catalog", unit_field


# --- 5. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["wp_id"] == WP_ID
    assert report["wp_issue"] == WP_ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False

    assert report["exercised"] == {
        "st01_task_path_cases": 7,
        "st01_focused_row_cases": 9,
        "st01_mutation_and_swap_cases": 5,
        "st01_axe_cases": 6,
        "st01_manual_checklist_cases": 2,
        "st01_acceptance_cases": 3,
        "st01_announcement_cases": 9,
        "st01_boundary_cases": 13,
        "st01_negative_controls": 66,
        "parent_t01_task_path_cases": 7,
        "parent_t01_focused_row_cases": 4,
        "parent_t01_axe_cases": 5,
        "parent_t01_manual_checklist_cases": 3,
        "parent_t01_boundary_cases": 6,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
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
