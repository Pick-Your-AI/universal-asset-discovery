"""Offline stdlib-only contract verification suite for UAD-E15-WP20-T01-ST02 (#1180).

Verifies the E15-20 Dashboard Responsive Layout contract
(``docs/architecture/contracts/e15-20-responsive-layout.md``) and parent T01
implementation
(``apps/dashboard/responsive/layout/e15_wp20_preserve_information_and_actions_at_agreed_mobil_model.py``)
against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/responsive/layout/``, #1179) and parent T01 fixtures
(``apps/dashboard/responsive/layout/fixtures.json``, #1153) using Python 3.12+
standard library only (plus pytest), 100% offline.

Package-specific invariant verified:
    No critical action hidden or unscrollable; wide comparisons offer
    accessible alternatives.

Testing requirements verified:
    Fixture viewport, text zoom, long labels and touch/keyboard interactions.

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

WORK_ITEM_ID = "UAD-E15-WP20-T01-ST02"
ISSUE_NUMBER = 1180
PARENT_WORK_ITEM_ID = "UAD-E15-WP20-T01"
PARENT_ISSUE_NUMBER = 1153
SIBLING_WORK_ITEM_ID = "UAD-E15-WP20-T01-ST01"
SIBLING_ISSUE_NUMBER = 1179

PACKAGE_INVARIANT = (
    "No critical action hidden or unscrollable; wide comparisons offer "
    "accessible alternatives."
)

MODEL_MODULE_KEY = "uad_e15_wp20_st02_responsive_layout"
MODEL_MODULE_PATH = (
    ROOT
    / "apps"
    / "dashboard"
    / "responsive"
    / "layout"
    / "e15_wp20_preserve_information_and_actions_at_agreed_mobil_model.py"
)


def _load_module(unique_name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


responsive_mod = _load_module(MODEL_MODULE_KEY, MODEL_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

RESPONSIVE_DIR = ROOT / "apps" / "dashboard" / "responsive" / "layout"
PARENT_FIXTURE_PATH = RESPONSIVE_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    RESPONSIVE_DIR / "test_e15_wp20_preserve_information_and_actions_at_agreed_mobil.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "responsive" / "layout"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp20_st01_responsive_design.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-20-responsive-layout.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP20-T01-ST02.md"

CASES_DATA = responsive_mod.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA = responsive_mod.load_fixture(ST01_CONTROLS_PATH)
PARENT_FIXTURE_DATA = responsive_mod.load_fixture(PARENT_FIXTURE_PATH)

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
        "capability_id": "UNEXERCISED-BROWSER-CSS-RENDER",
        "area": "live_browser_css_and_pixel_diffing",
        "status": "not_run",
        "detail": (
            "Live browser CSS rendering, visual pixel diffing, and computed contrast "
            "measurements do not run in offline stdlib verification; WCAG 2.2 reflow "
            "and action/information preservation are verified on structural snapshots."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-20-responsive-layout.md",
        "contract_keyword": "Live browser CSS rendering, visual pixel diffing",
    },
    {
        "capability_id": "UNEXERCISED-HARDWARE-TOUCH-GESTURES",
        "area": "hardware_touchscreen_gesture_capture",
        "status": "not_run",
        "detail": (
            "Physical touchscreen hardware gesture capture is not run offline; "
            "deterministic tap, scroll_into_view, swipe_region, target size, spacing, "
            "and single-pointer fallback are verified via ResponsiveInteractionSession."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-20-responsive-layout.md",
        "contract_keyword": "hardware touch-screen gesture capture",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_three_collections_rls_and_persistence",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog RLS and "
            "persistence are not executed offline; plane, tenant, and unit-record "
            "isolation are verified at the responsive view authorization boundary."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-COVERAGE",
        "area": "host_os_and_endpoint_platform_matrix",
        "status": "unknown",
        "detail": (
            "Host OS and endpoint collector platform-matrix compatibility entries "
            "remain not-yet-verified across desktop and mobile targets."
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
            "tests/contracts/test_e15_wp20_st02_verify_responsive_design_contrac.py "
            "with zero __init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-20-responsive-layout.md",
        "contract_keyword": "tests/contracts/uad/e15/responsive/layout/",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-OPT-IN-AND-COLLECTOR-EXEC",
        "area": "compute_participation_and_collector_execution",
        "status": "not_supported",
        "detail": (
            "Responsive layout inspection is strictly passive (read_only=true, "
            "passive_only=true, compute_opt_in_required=true, actions=[]); collector "
            "execution and BOINC/Folding@home compute participation are unsupported "
            "here and require a separately authorized action path under ADR 0002."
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
    elif isinstance(value, (list, tuple)):
        for item in value:
            keys.update(_collect_keys(item))
    return keys


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _evaluate_st01_viewport_case(case: dict[str, Any]) -> bool:
    result = responsive_mod.classify_breakpoint(
        case["width_px"],
        case["height_px"],
        case["text_zoom_pct"],
    )
    assert result["base_breakpoint"] == case["expected_base"]
    assert result["effective_breakpoint"] == case["expected_effective"]
    assert result["effective_css_width_px"] == case["expected_effective_css_width_px"]
    assert result["reflow_required"] is case["expected_reflow"]
    return True


def _evaluate_st01_layout_case(case: dict[str, Any]) -> bool:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}
    result = responsive_mod.evaluate_responsive_layout(
        case["view_id"],
        case["snapshot"],
        current_tenant_id=tenant_a if case["use_tenant"] else None,
        membership=membership if case["use_tenant"] else None,
        scopes=case["scopes"],
    )
    assert result["passed"] is case["expected_passed"], result["violations"]
    assert result["authorized"] is True
    assert result["plane"] == case["expected_plane"]
    assert result["collection"] == case["expected_collection"]
    assert result["viewport"]["effective_breakpoint"] == case["expected_effective_breakpoint"]
    assert result["viewport"]["reflow_required"] is case["expected_reflow"]
    assert list(result["violations"]) == case["expected_violations"]
    assert result["critical_actions_preserved"] == result["critical_actions_required"]
    assert result["information_fields_preserved"] == result["information_fields_required"]
    assert result["capabilities"] == responsive_mod.PASSIVE_CAPABILITIES
    assert not (_collect_keys(result) & FORBIDDEN_PASSIVE_KEYS)

    if "expected_wide_mode" in case:
        assert result["wide_comparison"] is not None
        assert result["wide_comparison"]["passed"] is True
        assert result["wide_comparison"]["active_mode"] == case["expected_wide_mode"]
    return True


def _evaluate_st01_long_label_case(case: dict[str, Any]) -> bool:
    result = responsive_mod.evaluate_long_label(case["spec"])
    assert result["passed"] is case["expected_passed"], result["violations"]
    assert list(result["violations"]) == case["expected_violations"]
    return True


def _evaluate_st01_wide_comparison_case(case: dict[str, Any]) -> bool:
    result = responsive_mod.evaluate_wide_comparison(
        case["view_id"],
        case["spec"],
        scopes=["catalog:read"],
    )
    assert result["passed"] is case["expected_passed"], result["violations"]
    assert result["narrow_or_zoomed"] is case["expected_narrow_or_zoomed"]
    assert list(result["violations"]) == case["expected_violations"]
    return True


def _evaluate_st01_interaction_case(case: dict[str, Any]) -> bool:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}
    controls = CASES_DATA["interaction_controls"][case["controls_key"]]

    kwargs: dict[str, Any] = {
        "view_id": case["view_id"],
        "width_px": case["width_px"],
        "height_px": case["height_px"],
        "text_zoom_pct": case["text_zoom_pct"],
        "controls": controls,
        "scopes": case["scopes"],
    }
    if case["use_tenant"]:
        kwargs["current_tenant_id"] = tenant_a
        kwargs["membership"] = membership
    if "comparison_mode" in case:
        kwargs["comparison_mode"] = case["comparison_mode"]
    if "available_comparison_modes" in case:
        kwargs["available_comparison_modes"] = tuple(case["available_comparison_modes"])

    session = responsive_mod.ResponsiveInteractionSession(**kwargs)
    initial = session.snapshot()
    assert initial["active_control_id"] == "skip-to-main-content"
    assert initial["focus_trapped"] is False

    for step_idx, step in enumerate(case["steps"]):
        if step["op"] == "key":
            snap = session.press_key(step["value"])
        elif step["op"] == "touch":
            snap = session.touch_interact(step["gesture"], step["target_id"])
        else:
            pytest.fail(f"Unknown interaction op: {step['op']}")

        ctx = f"{case['id']} step {step_idx}"
        assert snap["active_control_id"] == step["expected_active"], ctx
        if "expected_drawer_open" in step:
            assert snap["drawer_open"] is step["expected_drawer_open"], ctx
        if "expected_overflow_open" in step:
            assert snap["overflow_menu_open"] is step["expected_overflow_open"], ctx
        if "expected_focus_trapped" in step:
            assert snap["focus_trapped"] is step["expected_focus_trapped"], ctx
        if "expected_last_action" in step:
            assert snap["last_action_activated"] == step["expected_last_action"], ctx
        if "expected_scroll_offset_px" in step:
            assert snap["scroll_offset_px"] == step["expected_scroll_offset_px"], ctx
        if "expected_column_index" in step:
            assert snap["active_column_index"] == step["expected_column_index"], ctx
        if "expected_comparison_mode" in step:
            assert snap["comparison_mode"] == step["expected_comparison_mode"], ctx
    return True


def _evaluate_st01_tenant_switch_case(case: dict[str, Any]) -> bool:
    from_tenant = CASES_DATA["tenants"][case["from_tenant"]]
    to_tenant = CASES_DATA["tenants"][case["to_tenant"]]
    controls = CASES_DATA["interaction_controls"]["mobile_inventory_controls"]

    session = responsive_mod.ResponsiveInteractionSession(
        view_id=case["view_id"],
        width_px=case["width_px"],
        controls=controls,
        current_tenant_id=from_tenant,
        membership={"status": "active", "tenant_id": from_tenant},
        scopes=["tenant:read"],
    )
    assert session.snapshot()["cached_items_count"] == 1

    outcome = session.switch_tenant(
        to_tenant,
        membership={"status": case["to_membership_status"], "tenant_id": to_tenant},
        scopes=case["to_scopes"],
    )
    assert outcome["allowed"] is case["expected_allowed"]
    assert outcome["status"] == case["expected_status"]
    assert outcome["cached_items_cleared"] is case["expected_cached_items_cleared"]
    assert outcome["politeness"] == case["expected_politeness"]
    if "expected_code" in case:
        assert outcome["code"] == case["expected_code"]
    assert session.snapshot()["cached_items_count"] == case["expected_cached_items_count"]
    return True


def _evaluate_st01_boundary_case(case: dict[str, Any]) -> bool:
    res = responsive_mod.evaluate_boundary_state(
        loading=case.get("loading", False),
        elapsed_ms=case.get("elapsed_ms", 0),
        http_status=case.get("http_status"),
        code=case.get("code"),
        item_count=case.get("item_count", 0),
        width_px=case["width_px"],
        text_zoom_pct=case["text_zoom_pct"],
    )
    assert res["boundary"] == case["expected_boundary"]
    assert res["aria_live"] == case["expected_aria_live"]
    assert res["aria_busy"] is case["expected_aria_busy"]
    assert res["retryable"] is case["expected_retryable"]
    assert res["recovery_action_accessible"] is True
    return True


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay all scoped checks and return an auditable offline verification report."""
    viewport_results = [
        {"id": case["id"], "passed": _evaluate_st01_viewport_case(case)}
        for case in CASES_DATA["viewport_cases"]
    ]
    layout_results = [
        {"id": case["id"], "passed": _evaluate_st01_layout_case(case)}
        for case in CASES_DATA["layout_cases"]
    ]
    long_label_results = [
        {"id": case["id"], "passed": _evaluate_st01_long_label_case(case)}
        for case in CASES_DATA["long_label_cases"]
    ]
    wide_comparison_results = [
        {"id": case["id"], "passed": _evaluate_st01_wide_comparison_case(case)}
        for case in CASES_DATA["wide_comparison_cases"]
    ]
    interaction_results = [
        {"id": case["id"], "passed": _evaluate_st01_interaction_case(case)}
        for case in CASES_DATA["interaction_cases"]
    ]
    tenant_switch_results = [
        {"id": case["id"], "passed": _evaluate_st01_tenant_switch_case(case)}
        for case in CASES_DATA["tenant_switch_cases"]
    ]
    boundary_results = [
        {"id": case["id"], "passed": _evaluate_st01_boundary_case(case)}
        for case in CASES_DATA["boundary_cases"]
    ]

    total_controls = (
        len(CONTROLS_DATA["viewport_error_controls"])
        + len(CONTROLS_DATA["layout_violation_controls"])
        + len(CONTROLS_DATA["long_label_violation_controls"])
        + len(CONTROLS_DATA["long_label_error_controls"])
        + len(CONTROLS_DATA["wide_comparison_violation_controls"])
        + len(CONTROLS_DATA["wide_comparison_error_controls"])
        + len(CONTROLS_DATA["interaction_error_controls"])
        + len(CONTROLS_DATA["isolation_and_auth_controls"])
        + len(CONTROLS_DATA["boundary_error_controls"])
        + len(CONTROLS_DATA["fixture_loader_controls"])
    )

    all_passed = all(
        all(item["passed"] for item in group)
        for group in (
            viewport_results,
            layout_results,
            long_label_results,
            wide_comparison_results,
            interaction_results,
            tenant_switch_results,
            boundary_results,
        )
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
            "tests/contracts/test_e15_wp20_st02_verify_responsive_design_contrac.py "
            "tests/contracts/test_e15_wp20_st01_responsive_design.py "
            "apps/dashboard/responsive/layout/test_e15_wp20_preserve_information_and_actions_at_agreed_mobil.py"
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
            "st01_viewport_cases": len(viewport_results),
            "st01_layout_cases": len(layout_results),
            "st01_long_label_cases": len(long_label_results),
            "st01_wide_comparison_cases": len(wide_comparison_results),
            "st01_interaction_cases": len(interaction_results),
            "st01_tenant_switch_cases": len(tenant_switch_results),
            "st01_boundary_cases": len(boundary_results),
            "st01_negative_controls": total_controls,
            "parent_t01_viewport_cases": len(PARENT_FIXTURE_DATA["viewport_cases"]),
            "parent_t01_layout_cases": len(PARENT_FIXTURE_DATA["layout_cases"]),
            "parent_t01_long_label_cases": len(PARENT_FIXTURE_DATA["long_label_cases"]),
            "parent_t01_wide_comparison_cases": len(PARENT_FIXTURE_DATA["wide_comparison_cases"]),
            "parent_t01_boundary_cases": len(PARENT_FIXTURE_DATA["boundary_cases"]),
        },
        "assertions_summary": {
            "no_critical_action_hidden_or_unscrollable": True,
            "wide_comparisons_offer_accessible_alternatives": True,
            "agreed_viewports_and_zoom_reflow_verified": True,
            "long_labels_and_provenance_preserved": True,
            "touch_and_keyboard_parity_verified": True,
            "three_collections_isolation_enforced": True,
            "passive_discovery_only_no_compute": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def _baseline_action(label: str = "Synthetic action") -> dict[str, Any]:
    return {
        "label": label,
        "hidden": False,
        "scrollable_into_view": True,
        "clipped": False,
        "obscured": False,
        "width_px": 48,
        "height_px": 44,
        "spacing_px": 8,
        "hover_only": False,
        "keyboard_reachable": True,
        "touch_reachable": True,
    }


def _baseline_snapshot_for_view(view_id: str) -> dict[str, Any]:
    spec = responsive_mod.get_view_spec(view_id)
    actions = {
        action_id: _baseline_action(action_id.replace("_", " ").capitalize())
        for action_id in spec.critical_actions
    }
    preserved_info: dict[str, dict[str, Any]] = {}
    for field_name in spec.required_info_fields:
        entry: dict[str, Any] = {
            "visible_at_breakpoint": True,
            "clipped": False,
            "text": f"Synthetic {field_name.replace('_', ' ')}",
        }
        if field_name in {"provenance_status", "verification_status"}:
            entry["provenance_status"] = "unverified"
            entry["non_color_only"] = True
            entry["text"] = "Unverified [!]"
        if field_name == "disputed_claims":
            entry["provenance_status"] = "conflicting"
            entry["non_color_only"] = True
            entry["text"] = "Conflicting [!]"
        if field_name == "compute_opt_in_unchecked_default":
            entry["checked"] = False
        preserved_info[field_name] = entry

    snap: dict[str, Any] = {
        "width_px": 320,
        "height_px": 568,
        "text_zoom_pct": 200,
        "page_horizontal_overflow": False,
        "text_clipped": False,
        "overlap_detected": False,
        "actions": actions,
        "preserved_info": preserved_info,
    }
    if spec.wide_comparison:
        snap["wide_comparison"] = {
            "column_count": 3,
            "active_mode": "stacked_cards",
            "available_alternatives": ["stacked_cards", "column_switcher", "scoped_scroll_region"],
            "page_horizontal_overflow": False,
            "preserves_side_headings": True,
            "preserves_units_and_provenance": True,
            "dropped_columns": [],
            "dropped_statuses": [],
            "inferred_differences": 0,
        }
    return snap


# --- 1. Sibling artifacts, contract alignment, and purity checks ------------


def test_sibling_artifacts_exist_and_contract_aligns() -> None:
    for required_file in (
        MODEL_MODULE_PATH,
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
        RESPONSIVE_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"

    assert MODEL_MODULE_KEY in sys.modules
    bare_name = "e15_wp20_preserve_information_and_actions_at_agreed_mobil_model"
    assert bare_name not in sys.modules or sys.modules[bare_name] is not responsive_mod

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
    assert _markdown_block(doc_text, "BREAKPOINT TABLE") == responsive_mod.render_breakpoint_table()
    assert _markdown_block(doc_text, "VIEW TABLE") == responsive_mod.render_view_table()
    assert {case["view_id"] for case in CASES_DATA["layout_cases"]} == set(responsive_mod.VIEW_SPECS)

    readme_text = ST01_README_PATH.read_text(encoding="utf-8").lower()
    for token in ("synthetic", "cases.json", "negative-controls.json"):
        assert token in readme_text

    # AST purity check on parent model: no network or DB client imports.
    tree = ast.parse(MODEL_MODULE_PATH.read_text(encoding="utf-8"))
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


@pytest.mark.parametrize("case", CASES_DATA["viewport_cases"], ids=lambda c: c["id"])
def test_st01_viewport_and_text_zoom_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_viewport_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["layout_cases"], ids=lambda c: c["id"])
def test_st01_layout_cases_preserve_actions_and_info(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_layout_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["long_label_cases"], ids=lambda c: c["id"])
def test_st01_long_label_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_long_label_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["wide_comparison_cases"], ids=lambda c: c["id"])
def test_st01_wide_comparison_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_wide_comparison_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["interaction_cases"], ids=lambda c: c["id"])
def test_st01_interaction_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_interaction_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["tenant_switch_cases"], ids=lambda c: c["id"])
def test_st01_tenant_switch_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_tenant_switch_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_st01_boundary_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_boundary_case(case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["viewport_cases"], ids=lambda c: c["id"])
def test_parent_t01_viewport_cases_replay(case: dict[str, Any]) -> None:
    if "expected_error" in case:
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.classify_breakpoint(
                case["width_px"],
                case["height_px"],
                case["text_zoom_pct"],
            )
        assert exc_info.value.code == case["expected_error"]
        return

    res = responsive_mod.classify_breakpoint(
        case["width_px"],
        case["height_px"],
        case["text_zoom_pct"],
    )
    assert res["base_breakpoint"] == case["expected_base"]
    assert res["effective_breakpoint"] == case["expected_effective"]
    assert res["reflow_required"] is case["expected_reflow"]


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["layout_cases"], ids=lambda c: c["id"])
def test_parent_t01_layout_cases_replay(case: dict[str, Any]) -> None:
    tenant_a = PARENT_FIXTURE_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}
    res = responsive_mod.evaluate_responsive_layout(
        case["view_id"],
        case["snapshot"],
        current_tenant_id=tenant_a if case["use_tenant"] else None,
        membership=membership if case["use_tenant"] else None,
        scopes=case["scopes"],
    )
    assert res["passed"] is case["expected_passed"], res["violations"]
    assert list(res["violations"]) == case["expected_violations"]
    assert res["capabilities"] == responsive_mod.PASSIVE_CAPABILITIES


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["long_label_cases"], ids=lambda c: c["id"])
def test_parent_t01_long_label_cases_replay(case: dict[str, Any]) -> None:
    res = responsive_mod.evaluate_long_label(case["spec"])
    assert res["passed"] is case["expected_passed"], res["violations"]
    assert list(res["violations"]) == case["expected_violations"]


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["wide_comparison_cases"], ids=lambda c: c["id"])
def test_parent_t01_wide_comparison_cases_replay(case: dict[str, Any]) -> None:
    res = responsive_mod.evaluate_wide_comparison(
        case["view_id"],
        case["spec"],
        scopes=["catalog:read"],
    )
    assert res["passed"] is case["expected_passed"], res["violations"]
    assert list(res["violations"]) == case["expected_violations"]


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_parent_t01_boundary_cases_replay(case: dict[str, Any]) -> None:
    res = responsive_mod.evaluate_boundary_state(
        loading=case.get("loading", False),
        elapsed_ms=case.get("elapsed_ms", 0),
        http_status=case.get("http_status"),
        code=case.get("code"),
        item_count=case.get("item_count", 0),
        width_px=case["width_px"],
        text_zoom_pct=case["text_zoom_pct"],
    )
    assert res["boundary"] == case["expected_boundary"]
    assert res["aria_live"] == case["expected_aria_live"]
    assert res["aria_busy"] is case["expected_aria_busy"]
    assert res["recovery_action_accessible"] is True
    if "expected_retryable" in case:
        assert res["retryable"] is case["expected_retryable"]


def test_fixtures_and_docs_never_mutated_by_replays() -> None:
    watched_files = (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        PARENT_FIXTURE_PATH,
        CONTRACT_DOC_PATH,
        MODEL_MODULE_PATH,
    )
    before_digests = {path: _sha256(path) for path in watched_files}
    cases_snapshot = copy.deepcopy(CASES_DATA)
    controls_snapshot = copy.deepcopy(CONTROLS_DATA)
    parent_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA)

    report = build_contract_verification_report()
    assert report["all_passed"] is True

    assert CASES_DATA == cases_snapshot
    assert CONTROLS_DATA == controls_snapshot
    assert PARENT_FIXTURE_DATA == parent_snapshot
    assert {path: _sha256(path) for path in watched_files} == before_digests


# --- 3. ST01 Negative controls ----------------------------------------------


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["viewport_error_controls"], ids=lambda c: c["id"])
def test_negative_control_viewport_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        responsive_mod.classify_breakpoint(
            ctrl["width_px"],
            ctrl["height_px"],
            ctrl["text_zoom_pct"],
        )
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["layout_violation_controls"], ids=lambda c: c["id"])
def test_negative_control_layout_violations(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}
    snapshot = copy.deepcopy(ctrl["snapshot"])

    if "mutate_shell_skip_link_first_focusable" in ctrl:
        broken_a11y = copy.deepcopy(shell_a11y.a11y_contract())
        broken_a11y["skip_link"]["first_focusable"] = ctrl["mutate_shell_skip_link_first_focusable"]
        snapshot["shell_a11y"] = broken_a11y

    res = responsive_mod.evaluate_responsive_layout(
        ctrl["view_id"],
        snapshot,
        current_tenant_id=tenant_a if ctrl["use_tenant"] else None,
        membership=membership if ctrl["use_tenant"] else None,
        scopes=ctrl["scopes"],
    )
    assert res["passed"] is ctrl["expected_passed"]
    assert list(res["violations"]) == ctrl["expected_violations"]


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["long_label_violation_controls"], ids=lambda c: c["id"]
)
def test_negative_control_long_label_violations(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    res = responsive_mod.evaluate_long_label(ctrl["spec"])
    assert res["passed"] is ctrl["expected_passed"]
    assert list(res["violations"]) == ctrl["expected_violations"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["long_label_error_controls"], ids=lambda c: c["id"])
def test_negative_control_long_label_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        responsive_mod.evaluate_long_label(ctrl["spec"])
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["wide_comparison_violation_controls"], ids=lambda c: c["id"]
)
def test_negative_control_wide_comparison_violations(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    res = responsive_mod.evaluate_wide_comparison(
        ctrl["view_id"],
        ctrl["spec"],
        scopes=["catalog:read"],
    )
    assert res["passed"] is ctrl["expected_passed"]
    assert list(res["violations"]) == ctrl["expected_violations"]


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["wide_comparison_error_controls"], ids=lambda c: c["id"]
)
def test_negative_control_wide_comparison_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        responsive_mod.evaluate_wide_comparison(
            ctrl["view_id"],
            ctrl["spec"],
            scopes=["catalog:read"],
            shared_record=ctrl.get("shared_record"),
        )
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["interaction_error_controls"], ids=lambda c: c["id"])
def test_negative_control_interaction_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    session = responsive_mod.ResponsiveInteractionSession(
        view_id="device-inventory",
        width_px=320,
        height_px=568,
        text_zoom_pct=200,
        controls=CONTROLS_DATA["interaction_controls"]["negative_controls"],
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
    )
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        if ctrl["op"] == "touch":
            session.touch_interact(ctrl["gesture"], ctrl["target_id"])
        elif ctrl["op"] == "key":
            session.press_key(ctrl["key"])
        else:
            pytest.fail(f"Unknown interaction control op: {ctrl['op']}")
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["isolation_and_auth_controls"], ids=lambda c: c["id"]
)
def test_negative_control_isolation_and_auth(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    tenant_b = CONTROLS_DATA["tenants"]["tenant_b"]
    op = ctrl["op"]

    if op == "authorize":
        decision = responsive_mod.authorize_view_access(
            ctrl["view_id"],
            current_tenant_id=tenant_a if ctrl["use_tenant"] else None,
            membership=(
                {"status": ctrl["membership_status"], "tenant_id": tenant_a}
                if ctrl["use_tenant"]
                else None
            ),
            scopes=ctrl["scopes"],
        )
        assert decision["allowed"] is ctrl["expected_allowed"]
        assert decision["code"] == ctrl["expected_code"]
        assert decision["http_status"] == ctrl["expected_http_status"]
    elif op == "authorize_error":
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.authorize_view_access(
                ctrl["view_id"],
                current_tenant_id=tenant_a if ctrl["use_tenant"] else None,
                membership=(
                    {"status": ctrl["membership_status"], "tenant_id": tenant_a}
                    if ctrl["use_tenant"]
                    else None
                ),
                scopes=ctrl["scopes"],
            )
        assert exc_info.value.code == ctrl["expected_error"]
    elif op == "cross_tenant_row":
        bad_snap = copy.deepcopy(CASES_DATA["layout_cases"][0]["snapshot"])
        bad_snap["rows"] = [{"tenant_id": tenant_b, "label": "Foreign Synthetic Node"}]
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.evaluate_responsive_layout(
                ctrl["view_id"],
                bad_snap,
                current_tenant_id=tenant_a,
                membership={"status": "active", "tenant_id": tenant_a},
                scopes=ctrl["scopes"],
            )
        assert exc_info.value.code == ctrl["expected_error"]
    elif op == "private_text":
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.assert_non_private_text(ctrl["text"])
        assert exc_info.value.code == ctrl["expected_error"]
    else:
        pytest.fail(f"Unknown isolation control op: {op}")


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["boundary_error_controls"], ids=lambda c: c["id"])
def test_negative_control_boundary_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        responsive_mod.evaluate_boundary_state(
            http_status=ctrl["http_status"],
            code=ctrl["code"],
        )
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"])
def test_negative_control_fixture_loader(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
        json.dump(ctrl["payload"], tmp)
        tmp.flush()
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.load_fixture(Path(tmp.name))
    assert exc_info.value.code == ctrl["expected_error"]


# --- 4. Package-specific invariants & deep verification -------------------


def test_invariant_agreed_breakpoints_and_zoom_reflow_matrix() -> None:
    """Agreed widths across 100%-400% zoom classify bands/reflow deterministically and fail closed."""
    for preset, width_px, height_px, expected_base in responsive_mod.AGREED_VIEWPORTS:
        for zoom_pct in (100, 150, 200, 300, 400):
            res = responsive_mod.classify_breakpoint(width_px, height_px, zoom_pct)
            expected_css_w = max(1, (width_px * 100) // zoom_pct)
            assert res["base_breakpoint"] == expected_base, (preset, zoom_pct)
            assert res["effective_css_width_px"] == expected_css_w
            assert res["reflow_required"] is (
                expected_base == "mobile" or zoom_pct >= 200
            ), (preset, zoom_pct)
            if expected_base == "mobile" or expected_css_w < 640:
                assert res["effective_breakpoint"] == "mobile"
            elif expected_base == "tablet" or expected_css_w < 1024:
                assert res["effective_breakpoint"] == "tablet"
            else:
                assert res["effective_breakpoint"] == "desktop"

    invalid_inputs = (
        (319, 568, 100, "unsupported_viewport_width"),
        (320, 255, 100, "unsupported_viewport_height"),
        (320, 568, 99, "unsupported_text_zoom"),
        (1440, 900, 401, "unsupported_text_zoom"),
        (320.0, 568, 100, "unsupported_viewport_width"),
        (320, True, 100, "unsupported_viewport_height"),
        (320, 568, False, "unsupported_text_zoom"),
    )
    for w, h, zoom, expected_code in invalid_inputs:
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.classify_breakpoint(w, h, zoom)
        assert exc_info.value.code == expected_code


def test_invariant_no_critical_action_hidden_or_unscrollable_across_all_views() -> None:
    """Every declared view preserves all critical actions, target dimensions, and passive bounds."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    for view_id, spec in responsive_mod.VIEW_SPECS.items():
        snap = _baseline_snapshot_for_view(view_id)
        is_private = spec.plane.value == "private_user_device"
        res = responsive_mod.evaluate_responsive_layout(
            view_id,
            snap,
            current_tenant_id=tenant_a if is_private else None,
            membership=membership if is_private else None,
            scopes=[spec.required_scope],
        )
        assert res["passed"] is True, (view_id, res["violations"])
        assert res["critical_actions_preserved"] == list(spec.critical_actions)
        assert res["information_fields_preserved"] == list(spec.required_info_fields)
        assert res["capabilities"] == {
            "read_only": True,
            "passive_only": True,
            "compute_opt_in_required": True,
            "raw_export_allowed": False,
            "actions": [],
        }

        # Mutate the first critical action with each visibility/scrollability/reachability failure.
        first_action = spec.critical_actions[0]
        failure_mutations = (
            ({"hidden": True}, "critical_action_hidden"),
            ({"display_none": True}, "critical_action_hidden"),
            ({"aria_hidden": True}, "critical_action_hidden"),
            ({"scrollable_into_view": False}, "critical_action_unscrollable"),
            ({"clipped": True}, "critical_action_unscrollable"),
            ({"obscured": True}, "critical_action_obscured"),
            ({"width_px": 43}, "touch_target_too_small"),
            ({"height_px": 43}, "touch_target_too_small"),
            ({"spacing_px": 7}, "touch_target_spacing_insufficient"),
            ({"hover_only": True}, "hover_only_action_forbidden"),
            ({"keyboard_reachable": False}, "critical_action_not_keyboard_reachable"),
            ({"touch_reachable": False}, "critical_action_not_touch_reachable"),
            ({"label": "   "}, "critical_action_missing_label"),
        )
        for patch, expected_violation in failure_mutations:
            mutated = copy.deepcopy(snap)
            mutated["actions"][first_action].update(patch)
            failed = responsive_mod.evaluate_responsive_layout(
                view_id,
                mutated,
                current_tenant_id=tenant_a if is_private else None,
                membership=membership if is_private else None,
                scopes=[spec.required_scope],
            )
            assert failed["passed"] is False, (view_id, patch)
            assert expected_violation in failed["violations"], (view_id, patch, failed["violations"])


def test_invariant_wide_comparisons_accessible_alternatives_and_no_inferred_diffs() -> None:
    """Wide comparisons enforce accessible narrow/zoomed alternatives and preserve columns/statuses."""
    for view_id in ("hardware-compare", "software-compare"):
        # 1. Desktop table mode passes only with semantic table attributes and declared alternatives.
        desktop_ok = responsive_mod.evaluate_wide_comparison(
            view_id,
            {
                "width_px": 1280,
                "height_px": 800,
                "text_zoom_pct": 100,
                "column_count": 4,
                "active_mode": "table",
                "available_alternatives": ["table", "stacked_cards", "column_switcher"],
                "table_overflows_viewport": False,
                "page_horizontal_overflow": False,
                "table_role": "table",
                "has_caption": True,
                "has_col_scope": True,
                "has_row_scope": True,
                "dropped_columns": [],
                "dropped_statuses": [],
                "inferred_differences": 0,
            },
            scopes=["catalog:read"],
        )
        assert desktop_ok["passed"] is True
        assert desktop_ok["narrow_or_zoomed"] is False

        # 2. Desktop table that overflows viewport or runs at 200% zoom fails raw table mode.
        desktop_overflow = responsive_mod.evaluate_wide_comparison(
            view_id,
            {
                "width_px": 1024,
                "height_px": 768,
                "text_zoom_pct": 100,
                "column_count": 6,
                "active_mode": "table",
                "available_alternatives": ["table", "scoped_scroll_region"],
                "table_overflows_viewport": True,
                "page_horizontal_overflow": False,
                "table_role": "table",
                "has_caption": True,
                "has_col_scope": True,
                "has_row_scope": True,
            },
            scopes=["catalog:read"],
        )
        assert desktop_overflow["passed"] is False
        assert "wide_comparison_lacks_accessible_alternative" in desktop_overflow["violations"]

        # 3. Zoomed mobile (320 px, 400%) rejects scoped_scroll_region and accepts stacked_cards / column_switcher.
        zoomed_scroll = responsive_mod.evaluate_wide_comparison(
            view_id,
            {
                "width_px": 320,
                "height_px": 568,
                "text_zoom_pct": 400,
                "column_count": 3,
                "active_mode": "scoped_scroll_region",
                "available_alternatives": ["scoped_scroll_region", "stacked_cards"],
                "page_horizontal_overflow": False,
                "region_role": "region",
                "region_aria_label": "Wide comparison scroll region",
                "region_focusable": True,
                "sticky_row_header": True,
                "keyboard_scrollable": True,
                "scroll_buttons_available": True,
            },
            scopes=["catalog:read"],
        )
        assert zoomed_scroll["passed"] is False
        assert list(zoomed_scroll["violations"]) == ["zoomed_mobile_requires_stacked_or_switcher"]

        zoomed_switcher = responsive_mod.evaluate_wide_comparison(
            view_id,
            {
                "width_px": 320,
                "height_px": 568,
                "text_zoom_pct": 400,
                "column_count": 3,
                "active_mode": "column_switcher",
                "available_alternatives": ["column_switcher", "stacked_cards"],
                "page_horizontal_overflow": False,
                "switcher_keyboard_accessible": True,
                "switcher_touch_target_px": 44,
                "exposes_all_columns": True,
                "rows": [
                    {"attribute_label": "Baseline metric", "comparison_status": status}
                    for status in sorted(responsive_mod.COMPARISON_STATUSES)
                ],
            },
            scopes=["catalog:read"],
        )
        assert zoomed_switcher["passed"] is True, zoomed_switcher["violations"]

        # 4. Unknown comparison status fails closed.
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_status:
            responsive_mod.evaluate_wide_comparison(
                view_id,
                {
                    "width_px": 375,
                    "active_mode": "stacked_cards",
                    "available_alternatives": ["stacked_cards"],
                    "preserves_side_headings": True,
                    "preserves_units_and_provenance": True,
                    "rows": [{"attribute_label": "Clock", "comparison_status": "guessed"}],
                },
                scopes=["catalog:read"],
            )
        assert exc_status.value.code == "invalid_comparison_status"


def test_invariant_three_collections_isolation_and_consent_opt_in_separation() -> None:
    """Three collections stay strictly isolated; private consent keeps compute opt-in unchecked."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]

    # Private views fail closed for missing, revoked, expired, mismatched, and unscoped actors.
    for membership_status, expected_code in (
        ("revoked", "membership_revoked"),
        ("expired", "membership_expired"),
        ("missing", "membership_missing"),
    ):
        denied = responsive_mod.authorize_view_access(
            "device-inventory",
            current_tenant_id=tenant_a,
            membership={"status": membership_status, "tenant_id": tenant_a},
            scopes=["tenant:read"],
        )
        assert denied["allowed"] is False
        assert denied["code"] == expected_code
        assert denied["http_status"] == 403

    mismatch = responsive_mod.authorize_view_access(
        "device-inventory",
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_b},
        scopes=["tenant:read"],
    )
    assert mismatch["allowed"] is False
    assert mismatch["code"] == "tenant_mismatch"

    # Shared catalog views forbid tenant context and every UNIT_FIELDS key.
    for shared_view in ("hardware-compare", "software-compare"):
        for unit_key in sorted(responsive_mod.UNIT_FIELDS):
            with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_unit:
                responsive_mod.authorize_view_access(
                    shared_view,
                    scopes=["catalog:read"],
                    shared_record={unit_key: "synthetic-placeholder"},
                )
            assert exc_unit.value.code == "unit_record_in_shared_catalog", (shared_view, unit_key)

    # Consent interface fails if compute_opt_in_unchecked_default is pre-checked.
    consent_snap = _baseline_snapshot_for_view("consent-interface")
    consent_snap["preserved_info"]["compute_opt_in_unchecked_default"]["checked"] = True
    consent_fail = responsive_mod.evaluate_responsive_layout(
        "consent-interface",
        consent_snap,
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["consent:read"],
    )
    assert consent_fail["passed"] is False
    assert list(consent_fail["violations"]) == ["compute_opt_in_prechecked_forbidden"]


def test_invariant_long_labels_and_non_color_only_provenance() -> None:
    """Long labels wrap or offer accessible disclosures; provenance markers stay non-color-only."""
    # Public PURL tokens are permitted in long labels while private identifiers are rejected.
    purl_ok = responsive_mod.evaluate_long_label(
        {
            "text": "pkg:rpm/fedora/example-telemetry@2:4.12.0-0.rc3.el9_4?arch=x86_64",
            "width_px": 320,
            "height_px": 568,
            "text_zoom_pct": 400,
            "wrap_policy": "ellipsis_with_full_disclosure",
            "clipped": False,
            "horizontal_overflow": False,
            "overlaps_adjacent": False,
            "line_height_ratio": 1.2,
            "hover_only_disclosure": False,
            "full_text_accessible": True,
            "disclosure_keyboard_and_touch": True,
            "contains_provenance_badge": True,
            "badge_truncated": False,
            "non_color_only": True,
        }
    )
    assert purl_ok["passed"] is True
    assert purl_ok["viewport"]["effective_breakpoint"] == "mobile"

    for bad_text, expected_code in (
        ("Unit bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "private_value_in_layout"),
        ("Owner example-user@example.invalid", "private_value_in_layout"),
        ("NIC 02:00:00:00:00:01", "private_value_in_layout"),
        ("Hex 0123456789abcdef0123", "private_value_in_layout"),
        ("Handle tnt_0123456789abcdef", "private_handle_in_layout"),
        ("mac_address=02:00:00:00:00:01", "private_value_in_layout"),
        ("token=placeholder-value", "private_token_in_layout"),
    ):
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_priv:
            responsive_mod.assert_non_private_text(bad_text)
        assert exc_priv.value.code == expected_code

    # Unknown provenance status in layout snapshot fails closed.
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    bad_prov_snap = _baseline_snapshot_for_view("device-details-evidence")
    bad_prov_snap["preserved_info"]["provenance_status"]["provenance_status"] = "assumed"
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_prov:
        responsive_mod.evaluate_responsive_layout(
            "device-details-evidence",
            bad_prov_snap,
            current_tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes=["tenant:read"],
        )
    assert exc_prov.value.code == "invalid_provenance_status"


def test_invariant_touch_keyboard_parity_escape_recovery_and_boundary_states() -> None:
    """Touch/keyboard parity, skip-link first focus, Escape restoration, and boundary states hold."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_empty:
        responsive_mod.ResponsiveInteractionSession(
            view_id="device-inventory",
            width_px=320,
            controls=[],
            current_tenant_id=tenant_a,
            membership=membership,
            scopes=["tenant:read"],
        )
    assert exc_empty.value.code == "empty_controls"

    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_skip:
        responsive_mod.ResponsiveInteractionSession(
            view_id="device-inventory",
            width_px=320,
            controls=[{"id": "inspect-device-btn", "label": "Inspect device"}],
            current_tenant_id=tenant_a,
            membership=membership,
            scopes=["tenant:read"],
        )
    assert exc_skip.value.code == "skip_link_not_first"

    shared_session = responsive_mod.ResponsiveInteractionSession(
        view_id="software-compare",
        width_px=320,
        text_zoom_pct=400,
        controls=CASES_DATA["interaction_controls"]["compare_controls"],
        scopes=["catalog:read"],
    )
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_shared:
        shared_session.switch_tenant(
            tenant_a,
            membership=membership,
            scopes=["tenant:read"],
        )
    assert exc_shared.value.code == "tenant_context_on_shared_catalog"

    # Boundary states at 320 px / 400% zoom preserve WCAG live-region semantics and recovery access.
    for status_code, expected_boundary, expected_live in (
        (401, "denied", "assertive"),
        (402, "denied", "assertive"),
        (403, "denied", "assertive"),
        (400, "error", "assertive"),
        (404, "error", "assertive"),
        (429, "error", "assertive"),
        (500, "error", "assertive"),
    ):
        res = responsive_mod.evaluate_boundary_state(
            http_status=status_code,
            width_px=320,
            text_zoom_pct=400,
        )
        assert res["boundary"] == expected_boundary
        assert res["aria_live"] == expected_live
        assert res["recovery_action_accessible"] is True
        assert res["viewport"]["effective_breakpoint"] == "mobile"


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
        "st01_viewport_cases": len(CASES_DATA["viewport_cases"]),
        "st01_layout_cases": len(CASES_DATA["layout_cases"]),
        "st01_long_label_cases": len(CASES_DATA["long_label_cases"]),
        "st01_wide_comparison_cases": len(CASES_DATA["wide_comparison_cases"]),
        "st01_interaction_cases": len(CASES_DATA["interaction_cases"]),
        "st01_tenant_switch_cases": len(CASES_DATA["tenant_switch_cases"]),
        "st01_boundary_cases": len(CASES_DATA["boundary_cases"]),
        "st01_negative_controls": 48,
        "parent_t01_viewport_cases": len(PARENT_FIXTURE_DATA["viewport_cases"]),
        "parent_t01_layout_cases": len(PARENT_FIXTURE_DATA["layout_cases"]),
        "parent_t01_long_label_cases": len(PARENT_FIXTURE_DATA["long_label_cases"]),
        "parent_t01_wide_comparison_cases": len(PARENT_FIXTURE_DATA["wide_comparison_cases"]),
        "parent_t01_boundary_cases": len(PARENT_FIXTURE_DATA["boundary_cases"]),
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
