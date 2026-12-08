"""Offline stdlib-only contract verification suite for UAD-E15-WP21-T01-ST02 (#1182).

Verifies the Dashboard Reusable Offline Journeys Testing Contract
(``docs/architecture/contracts/e15-21-testing-journeys.md``) and parent T01
implementation
(``apps/dashboard/testing/journeys/e15_wp21_reusable_offline_dashboard_journeys_with_control_model.py``)
against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/testing/journeys/``, #1181) and parent T01 fixtures
(``apps/dashboard/testing/journeys/fixtures.json``, #1154) using Python 3.12+
standard library only (plus pytest), 100% offline.

Package-specific invariant verified:
    Verify inventory, catalog, history, consent, access denial and export;
    preserve actual browser coverage limits. Record command, exit, assertions
    and any unexercised capability.

Testing requirements verified:
    Browser tests with masked local fixture snapshots, pending/error states and
    tenant switch.

Records explicit unexercised capabilities (including ``unknown``, ``not_run``,
and ``not_supported`` states) and passive-only / non-approval invariants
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

WORK_ITEM_ID = "UAD-E15-WP21-T01-ST02"
ISSUE_NUMBER = 1182
PARENT_WORK_ITEM_ID = "UAD-E15-WP21-T01"
PARENT_ISSUE_NUMBER = 1154
SIBLING_WORK_ITEM_ID = "UAD-E15-WP21-T01-ST01"
SIBLING_ISSUE_NUMBER = 1181

PACKAGE_INVARIANT = (
    "Verify inventory, catalog, history, consent, access denial and export; "
    "preserve actual browser coverage limits."
)

JOURNEYS_MODULE_KEY = "uad_e15_wp21_st02_journeys_model"
JOURNEYS_DIR = ROOT / "apps" / "dashboard" / "testing" / "journeys"
JOURNEYS_MODULE_PATH = (
    JOURNEYS_DIR / "e15_wp21_reusable_offline_dashboard_journeys_with_control_model.py"
)


def _load_module(unique_name: str, path: Path) -> Any:
    """Load a module under a unique sys.modules key before executing it."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


journeys = _load_module(JOURNEYS_MODULE_KEY, JOURNEYS_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.consent.interface import (  # noqa: E402
    e15_wp18_show_grant_scope_source_and_revoke_consequences as consent_model,
)
from apps.dashboard.export.download import (  # noqa: E402
    e15_wp16_provide_tenant_scoped_bounded_export_with_warnin as export_model,
)

PARENT_FIXTURE_PATH = JOURNEYS_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    JOURNEYS_DIR / "test_e15_wp21_reusable_offline_dashboard_journeys_with_control.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "testing" / "journeys"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp21_st01_ui_testing.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-21-testing-journeys.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP21-T01-ST02.md"

CASES_DATA = journeys.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA = journeys.load_fixture(PARENT_FIXTURE_PATH)

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "JourneyContractError": journeys.JourneyContractError,
    "JourneySecurityError": journeys.JourneySecurityError,
    "ConsentInterfaceSecurityError": consent_model.ConsentInterfaceSecurityError,
    "ExportSecurityError": export_model.ExportSecurityError,
    "ValueError": ValueError,
}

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

EXPECTED_SIX_DOMAINS: tuple[str, ...] = (
    "inventory",
    "catalog",
    "history",
    "consent",
    "access_denial",
    "export",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-DOM-RENDERING",
        "capability": "live_dom_rendering",
        "layer": "live_browser_runtime",
        "status": "not_run",
        "detail": (
            "No live browser DOM engine runs in the stdlib-only offline Python harness; "
            "view structures, routes, and boundaries are verified offline."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-21-testing-journeys.md",
        "contract_keyword": "No live browser DOM engine runs in the stdlib-only offline Python harness.",
    },
    {
        "capability_id": "UNEXERCISED-CSS-COMPUTED-LAYOUT",
        "capability": "css_computed_layout_and_breakpoints",
        "layer": "live_browser_runtime",
        "status": "not_run",
        "detail": (
            "CSS layout and 320px/640px/1024px responsive geometry require a browser engine "
            "and are not computed in the offline Python contract suite."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-21-testing-journeys.md",
        "contract_keyword": "320px/640px/1024px responsive geometry require a browser engine.",
    },
    {
        "capability_id": "UNEXERCISED-VISUAL-PIXEL-CONTRAST",
        "capability": "visual_pixel_contrast_and_focus_ring",
        "layer": "live_browser_runtime",
        "status": "not_run",
        "detail": (
            "Rendered pixel contrast and focus-ring visibility cannot be measured offline; "
            "semantic ARIA landmarks and live-region politeness are verified structurally."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-21-testing-journeys.md",
        "contract_keyword": "Rendered pixel contrast and focus-ring visibility cannot be measured offline.",
    },
    {
        "capability_id": "UNEXERCISED-REAL-POINTER-FOCUS-EVENTS",
        "capability": "real_pointer_and_focus_events",
        "layer": "live_browser_runtime",
        "status": "not_run",
        "detail": (
            "Real DOM focus movement and pointer hit-testing require a live browser runtime."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-21-testing-journeys.md",
        "contract_keyword": "Real DOM focus movement and pointer hit-testing require a live browser.",
    },
    {
        "capability_id": "UNEXERCISED-SCREEN-READER-AUDIO",
        "capability": "real_screen_reader_audio",
        "layer": "assistive_device_runtime",
        "status": "not_run",
        "detail": (
            "NVDA/JAWS/VoiceOver/Orca verification requires manual device execution (E15-19)."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-21-testing-journeys.md",
        "contract_keyword": "NVDA/JAWS/VoiceOver/Orca verification requires manual device execution (E15-19).",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-HTTP-COOKIES",
        "capability": "live_http_network_and_cookies",
        "layer": "live_browser_runtime",
        "status": "not_run",
        "detail": (
            "Controlled offline fixture backend intercepts all requests with zero sockets or cookies."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-21-testing-journeys.md",
        "contract_keyword": "Controlled offline fixture backend intercepts all requests with zero sockets or cookies.",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "capability": "postgres_three_collections_rls_persistence",
        "layer": "database_runtime",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog RLS and persistence "
            "do not execute in offline Python; plane separation is verified at the contract boundary."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-COVERAGE",
        "capability": "host_os_and_collector_platform_matrix",
        "layer": "platform_matrix",
        "status": "unknown",
        "detail": (
            "Real hardware and OS collector platform-matrix compatibility entries remain "
            "not-yet-verified and are never mutated by offline verification."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-PATH",
        "capability": "nested_contract_directory_layout",
        "layer": "packaging_layout",
        "status": "not_run",
        "detail": (
            "Delivered at globally unique basename "
            "tests/contracts/test_e15_wp21_st02_verify_ui_testing_contract.py with zero "
            "__init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-21-testing-journeys.md",
        "contract_keyword": "tests/contracts/uad/e15/testing/journeys/",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-OPT-IN-AND-COLLECTOR-EXEC",
        "capability": "compute_participation_and_collector_execution",
        "layer": "compute_and_control_plane",
        "status": "not_supported",
        "detail": (
            "Offline UI testing journeys are strictly passive (read_only=true, passive_only=true, "
            "actions=[], workload_dispatch_count=0); BOINC/Folding@home compute participation and "
            "collector execution are unsupported here and require separate opt-in under ADR 0002."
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


def _journey_by_id(fixture: dict[str, Any], journey_id: str) -> dict[str, Any]:
    for item in fixture["journeys"]:
        if item["id"] == journey_id:
            return item
    raise KeyError(journey_id)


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


def _new_tenant_a_session(
    *,
    scopes: list[str] | None = None,
) -> tuple[Any, Any, dict[str, Any]]:
    backend = journeys.ControlledFixtureBackend(CASES_DATA)
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    session = journeys.DashboardJourneySession(
        backend,
        tenant_id=tenant_a["tenant_id"],
        authorized_tenants=[
            CASES_DATA["tenants"]["tenant_a"]["tenant_id"],
            CASES_DATA["tenants"]["tenant_b"]["tenant_id"],
        ],
        scopes=scopes
        or [
            "tenant:read",
            "catalog:read",
            "consent:read",
            "consent:write",
            "privacy:export",
        ],
        membership=tenant_a["membership"],
        actor_spec=tenant_a["actor_admin"],
    )
    return backend, session, tenant_a


def _verify_step_snapshot(step: dict[str, Any], *, context_id: str) -> None:
    snap = step["snapshot"]
    if snap is None:
        return
    assert snap["masked"] is True, context_id
    journeys.assert_snapshot_masked(snap, where=f"{context_id}:{step['step_id']}")
    assert shell_a11y.validate_a11y_contract(snap["view"]["a11y"]) == (), context_id
    assert snap["capabilities"] == journeys.PASSIVE_CAPABILITIES, context_id
    assert not (_collect_keys(snap["view"]) & FORBIDDEN_PASSIVE_KEYS), context_id


def _evaluate_st01_journey(journey_spec: dict[str, Any]) -> dict[str, Any]:
    assert journey_spec["synthetic"] is True
    report = journeys.run_journey(CASES_DATA, journey_spec)
    assert report["journey_id"] == journey_spec["id"]
    assert report["workload_dispatch_count"] == journey_spec["expected"]["workload_dispatch_count"]
    assert report["workload_dispatch_count"] == 0
    assert report["browser_coverage"]["live_browser_verified"] is False
    assert report["browser_coverage"]["limits_preserved"] is True

    for step in report["steps"]:
        _verify_step_snapshot(step, context_id=journey_spec["id"])
    return report


def _evaluate_journey_security_control(ctrl: dict[str, Any]) -> bool:
    assert ctrl["synthetic"] is True
    backend, session, tenant_a = _new_tenant_a_session()
    exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
    op = ctrl["operation"]

    with pytest.raises(exc_type) as exc_info:
        if op == "navigate_catalog_with_tenant":
            session.navigate_catalog(
                kind=ctrl["kind"],
                pass_tenant_context=ctrl["pass_tenant_context"],
            )
        elif op == "navigate_catalog_with_unit_record":
            session.navigate_catalog(
                kind=ctrl["kind"],
                override_catalog_doc=ctrl["override_catalog_doc"],
            )
        elif op == "consent_bundled_compute":
            session.navigate_consent(
                action="grant",
                action_params=ctrl["action_params"],
            )
        elif op == "export_as_collector":
            session.navigate_export(
                action="request_and_download",
                actor_override=tenant_a[ctrl["actor_key"]],
                action_params=ctrl["action_params"],
            )
        elif op == "coverage_claim_live_browser":
            session.coverage_report(claim_live_browser=ctrl["claim_live_browser"])
        elif op == "coverage_override_capability":
            journeys.evaluate_browser_coverage(
                claimed_exercised_override=ctrl["claimed_exercised_override"]
            )
        elif op == "resolve_boundary_state":
            journeys.resolve_boundary_state(**ctrl["kwargs"])
        else:
            raise AssertionError(f"Unhandled security negative control op: {op!r}")

    assert exc_info.value.code == ctrl["expected_code"]  # type: ignore[attr-defined]
    if "expected_http_status" in ctrl:
        assert exc_info.value.http_status == ctrl["expected_http_status"]  # type: ignore[attr-defined]
    if "expected_workload_dispatch_count" in ctrl:
        assert backend.dispatch_sink.count == ctrl["expected_workload_dispatch_count"]
    return True


def _evaluate_snapshot_masking_control(ctrl: dict[str, Any]) -> bool:
    assert ctrl["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
    op = ctrl["operation"]

    with pytest.raises(exc_type) as exc_info:
        if op == "assert_snapshot_masked":
            journeys.assert_snapshot_masked(ctrl["payload"], where=ctrl["id"])
        elif op == "compare_masked_snapshots":
            journeys.compare_masked_snapshots(ctrl["actual"], ctrl["expected"])
        else:
            raise AssertionError(f"Unhandled masking negative control op: {op!r}")

    assert exc_info.value.code == ctrl["expected_code"]  # type: ignore[attr-defined]
    return True


def _evaluate_tenant_switch_control(ctrl: dict[str, Any]) -> bool:
    assert ctrl["synthetic"] is True
    _, session, _ = _new_tenant_a_session()
    op = ctrl["operation"]

    if op == "deliver_async_response":
        session.navigate_inventory()
        session.switch_tenant(ctrl["switch_to"])
        res = session.deliver_async_response(
            response_epoch=ctrl["response_epoch"],
            response_seq=ctrl["response_seq"],
            response_tenant_id=ctrl["response_tenant_id"],
            payload={"items": [{"display_name": "Stale Synthetic Bleed"}]},
        )
        assert res["accepted"] is ctrl["expected_accepted"]
        assert res["discarded"] is ctrl["expected_discarded"]
        assert res["reason"] == ctrl["expected_reason"]
        assert len(session.discarded_stale_responses) == 1
    elif op == "switch_tenant":
        exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
        with pytest.raises(exc_type):
            session.switch_tenant(ctrl["new_tenant_id"])
    else:
        raise AssertionError(f"Unhandled tenant-switch negative control op: {op!r}")
    return True


def _evaluate_contract_validation_control(ctrl: dict[str, Any]) -> bool:
    assert ctrl["synthetic"] is True
    backend, session, tenant_a = _new_tenant_a_session()
    exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
    op = ctrl["operation"]

    with pytest.raises(exc_type) as exc_info:
        if op == "resolve_boundary_state":
            journeys.resolve_boundary_state(**ctrl["kwargs"])
        elif op == "capture_before_render":
            session.capture_masked_snapshot(step_id="no-view")
        elif op == "tenant_bundle":
            backend.tenant_bundle(ctrl["tenant_alias_or_id"])
        elif op == "advance_clock":
            backend.advance_clock(ctrl["seconds"])
        elif op == "fetch_catalog":
            backend.fetch_catalog(kind=ctrl["kind"])
        elif op == "run_consent_action":
            backend.run_consent_action(
                tenant_id=tenant_a["tenant_id"],
                membership=tenant_a["membership"],
                scopes=frozenset({"consent:read"}),
                action=ctrl["action"],
            )
        elif op == "run_export_action":
            backend.run_export_action(
                tenant_id=tenant_a["tenant_id"],
                actor_spec=tenant_a["actor_admin"],
                action=ctrl["action"],
            )
        elif op == "run_journey_step":
            fake_journey = {
                "id": "invalid-step-journey",
                "initial_session": {"tenant_id": "tenant_a"},
                "steps": [{"step_id": "bad-step", "action": ctrl["action"]}],
            }
            journeys.run_journey(CASES_DATA, fake_journey)
        else:
            raise AssertionError(f"Unhandled contract validation op: {op!r}")

    assert exc_info.value.code == ctrl["expected_code"]  # type: ignore[attr-defined]
    return True


def _evaluate_fixture_loader_control(ctrl: dict[str, Any]) -> bool:
    assert ctrl["synthetic"] is True
    exc_type = EXCEPTION_TYPES[ctrl["expected_exception"]]
    op = ctrl["operation"]

    if op == "load_fixture":
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
            json.dump(ctrl["payload"], tmp)
            tmp.flush()
            with pytest.raises(exc_type) as exc_info:
                journeys.load_fixture(Path(tmp.name))
    elif op == "init_backend":
        with pytest.raises(exc_type) as exc_info:
            journeys.ControlledFixtureBackend(ctrl["payload"])
    else:
        raise AssertionError(f"Unhandled fixture loader op: {op!r}")

    assert exc_info.value.code == ctrl["expected_code"]  # type: ignore[attr-defined]
    return True


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay all scoped ST01 & parent T01 checks and return an auditable offline report."""
    journey_results = []
    for journey_spec in CASES_DATA["journeys"]:
        report = _evaluate_st01_journey(journey_spec)
        journey_results.append(
            {
                "id": journey_spec["id"],
                "step_count": len(report["steps"]),
                "workload_dispatch_count": report["workload_dispatch_count"],
                "passed": True,
            }
        )

    boundary_results = []
    for case in CASES_DATA["boundary_threshold_cases"]:
        boundary = journeys.resolve_boundary_state(**case["kwargs"])
        exp = case["expected"]
        ok = (
            boundary["status"] == exp["status"]
            and boundary["aria_busy"] is exp["aria_busy"]
            and boundary["announcement"]["aria_live"] == exp["politeness"]
            and boundary["focus"] == exp["focus"]
            and boundary["http_status"] == exp["http_status"]
            and boundary["code"] == exp["code"]
        )
        boundary_results.append({"id": case["id"], "passed": ok})

    masking_results = []
    for case in CASES_DATA["snapshot_masking_cases"]:
        masked, summary = journeys.mask_snapshot_payload(
            case["input"], mask_timestamps=case["mask_timestamps"]
        )
        journeys.assert_snapshot_masked(masked, where=case["id"])
        ok = (
            all(masked[k] == v for k, v in case["expected_masked_values"].items())
            and summary["stripped_keys"] == case["expected_stripped_keys"]
            and summary["raw_returned"] is case["expected_raw_returned"]
            and summary["redacted_text_count"] == case["expected_redacted_text_count"]
        )
        masking_results.append({"id": case["id"], "passed": ok})

    drift_results = []
    for case in CASES_DATA["snapshot_drift_cases"]:
        pinned = CASES_DATA["pinned_snapshots"][case["pinned_snapshot_key"]]
        mutated = copy.deepcopy(pinned)
        for mutation in case["mutations"]:
            node: Any = mutated
            for part in mutation["path"][:-1]:
                node = node[part]
            node[mutation["path"][-1]] = mutation["value"]
        diff = journeys.compare_masked_snapshots(mutated, pinned)
        actual_paths = {entry["path"] for entry in diff["diffs"]}
        ok = (
            diff["matched"] is case["expected_matched"]
            and diff["diff_count"] >= len(case["expected_diff_paths"])
            and all(p in actual_paths for p in case["expected_diff_paths"])
        )
        drift_results.append({"id": case["id"], "passed": ok})

    parent_journey_results = []
    for parent_journey in PARENT_FIXTURE_DATA["journeys"]:
        p_report = journeys.run_journey(PARENT_FIXTURE_DATA, parent_journey)
        parent_journey_results.append(
            {
                "id": parent_journey["id"],
                "passed": (
                    p_report["workload_dispatch_count"] == 0
                    and p_report["browser_coverage"]["live_browser_verified"] is False
                    and p_report["browser_coverage"]["limits_preserved"] is True
                ),
            }
        )

    security_ctrl_results = [
        {"id": c["id"], "passed": _evaluate_journey_security_control(c)}
        for c in CONTROLS_DATA["journey_security_controls"]
    ]
    masking_ctrl_results = [
        {"id": c["id"], "passed": _evaluate_snapshot_masking_control(c)}
        for c in CONTROLS_DATA["snapshot_masking_controls"]
    ]
    tenant_ctrl_results = [
        {"id": c["id"], "passed": _evaluate_tenant_switch_control(c)}
        for c in CONTROLS_DATA["tenant_switch_and_async_fencing_controls"]
    ]
    validation_ctrl_results = [
        {"id": c["id"], "passed": _evaluate_contract_validation_control(c)}
        for c in CONTROLS_DATA["contract_validation_controls"]
    ]
    loader_ctrl_results = [
        {"id": c["id"], "passed": _evaluate_fixture_loader_control(c)}
        for c in CONTROLS_DATA["fixture_loader_controls"]
    ]

    total_controls = (
        len(security_ctrl_results)
        + len(masking_ctrl_results)
        + len(tenant_ctrl_results)
        + len(validation_ctrl_results)
        + len(loader_ctrl_results)
    )

    coverage = journeys.evaluate_browser_coverage()
    all_passed = (
        all(item["passed"] for item in journey_results)
        and all(item["passed"] for item in boundary_results)
        and all(item["passed"] for item in masking_results)
        and all(item["passed"] for item in drift_results)
        and all(item["passed"] for item in parent_journey_results)
        and all(item["passed"] for item in security_ctrl_results)
        and all(item["passed"] for item in masking_ctrl_results)
        and all(item["passed"] for item in tenant_ctrl_results)
        and all(item["passed"] for item in validation_ctrl_results)
        and all(item["passed"] for item in loader_ctrl_results)
        and coverage["live_browser_verified"] is False
        and coverage["limits_preserved"] is True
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
            "tests/contracts/test_e15_wp21_st02_verify_ui_testing_contract.py "
            "tests/contracts/test_e15_wp21_st01_ui_testing.py "
            "apps/dashboard/testing/journeys/test_e15_wp21_reusable_offline_dashboard_journeys_with_control.py"
        ),
        "expected_exit_code": 0,
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "live_browser_verified": coverage["live_browser_verified"],
        "browser_limits_preserved": coverage["limits_preserved"],
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "domains_verified": list(EXPECTED_SIX_DOMAINS),
        "exercised": {
            "st01_journeys": len(journey_results),
            "st01_boundary_threshold_cases": len(boundary_results),
            "st01_snapshot_masking_cases": len(masking_results),
            "st01_snapshot_drift_cases": len(drift_results),
            "st01_pinned_snapshots": len(CASES_DATA["pinned_snapshots"]),
            "st01_negative_controls": total_controls,
            "parent_t01_journeys": len(parent_journey_results),
            "parent_t01_negative_controls": len(PARENT_FIXTURE_DATA["negative_controls"]),
            "offline_browser_capabilities_exercised": coverage["exercised_count"],
            "offline_browser_capabilities_unexercised": coverage["unexercised_count"],
        },
        "assertions_summary": {
            "inventory_verified": True,
            "catalog_hardware_and_software_verified": True,
            "history_verified": True,
            "consent_passive_compute_separation_verified": True,
            "access_denial_verified": True,
            "export_masked_and_receipt_verified": True,
            "pending_slow_empty_error_boundaries_verified": True,
            "tenant_switch_and_epoch_fencing_verified": True,
            "masked_snapshots_and_drift_verified": True,
            "browser_coverage_limits_preserved": True,
            "zero_workload_dispatch_verified": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, contract alignment, and purity checks ------------


def test_sibling_artifacts_exist_and_contract_aligns() -> None:
    for required_file in (
        JOURNEYS_MODULE_PATH,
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
        JOURNEYS_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"

    assert JOURNEYS_MODULE_KEY in sys.modules
    parent_mod_key = "e15_wp21_reusable_offline_dashboard_journeys_with_control_model"
    assert parent_mod_key not in sys.modules or sys.modules[parent_mod_key] is not journeys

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
    assert _markdown_block(doc_text, "DOMAIN TABLE") == journeys.render_domain_table()
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == journeys.render_boundary_table()
    assert _markdown_block(doc_text, "COVERAGE TABLE") == journeys.render_coverage_table()
    assert _markdown_block(doc_text, "CASE TABLE") == journeys.render_case_table(PARENT_FIXTURE_DATA)

    readme_text = ST01_README_PATH.read_text(encoding="utf-8").lower()
    for token in ("synthetic", "cases.json", "negative-controls.json"):
        assert token in readme_text

    parent_neg_ids = {n["id"] for n in PARENT_FIXTURE_DATA["negative_controls"]}
    st01_neg_ids = {n["id"] for n in CASES_DATA["negative_controls"]}
    assert parent_neg_ids <= st01_neg_ids

    # AST purity check on the parent journeys module: no network/DB/browser-driver imports.
    tree = ast.parse(JOURNEYS_MODULE_PATH.read_text(encoding="utf-8"))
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


@pytest.mark.parametrize("journey_spec", CASES_DATA["journeys"], ids=lambda j: j["id"])
def test_st01_journeys_execute_with_masked_snapshots_and_zero_dispatch(
    journey_spec: dict[str, Any],
) -> None:
    report = _evaluate_st01_journey(journey_spec)
    assert len(report["steps"]) == len(journey_spec["steps"])


@pytest.mark.parametrize("journey_spec", PARENT_FIXTURE_DATA["journeys"], ids=lambda j: j["id"])
def test_parent_t01_journeys_replay_cleanly(journey_spec: dict[str, Any]) -> None:
    assert PARENT_FIXTURE_DATA["synthetic"] is True
    report = journeys.run_journey(PARENT_FIXTURE_DATA, journey_spec)
    assert report["workload_dispatch_count"] == 0
    assert report["browser_coverage"]["live_browser_verified"] is False
    assert report["browser_coverage"]["limits_preserved"] is True
    for step in report["steps"]:
        _verify_step_snapshot(step, context_id=f"parent:{journey_spec['id']}")


def test_six_domains_and_three_collections_separation() -> None:
    """Verify inventory, catalog (hw+sw), history, consent, access denial, and export end-to-end."""
    journey_spec = _journey_by_id(CASES_DATA, "full-six-domain-journey")
    exp = journey_spec["expected"]
    report = _evaluate_st01_journey(journey_spec)

    assert report["domains_covered"] == exp["domains_covered"]
    assert set(report["domains_covered"]) == {
        "inventory",
        "catalog",
        "history",
        "consent",
        "export",
    }
    steps = {s["step_id"]: s for s in report["steps"]}

    # 1. Inventory (E15-03, user_data): explicit unmanaged/offline/conflicting/unverified
    inv_view = steps["inv-ready"]["view"]
    inv_exp = exp["step_expectations"]["inv-ready"]
    assert inv_view["plane"] == inv_exp["plane"] == "private_user_device"
    assert inv_view["collection"] == inv_exp["collection"] == "user_data"
    assert inv_view["boundary"]["status"] == inv_exp["boundary_status"] == "ready"
    inv_items = inv_view["content"]["items"]
    assert len(inv_items) == inv_exp["item_count"] == 2
    assert inv_items[1]["scope_hint"]["management_status"] == "unmanaged"
    assert inv_items[1]["facts"]["os_version"]["status"] == "conflicting"
    assert inv_items[1]["facts"]["model"]["status"] == "unverified"

    # 2. Catalog hardware (E15-05, hardware_catalog): shared_catalog, unit_data excluded, unresolved/unknown explicit
    hw_view = steps["cat-hw-ready"]["view"]
    hw_exp = exp["step_expectations"]["cat-hw-ready"]
    assert hw_view["plane"] == hw_exp["plane"] == "shared_catalog"
    assert hw_view["collection"] == hw_exp["collection"] == "hardware_catalog"
    assert hw_view["content"]["unit_data"] == hw_exp["unit_data"] == "excluded"
    hw_card = hw_view["content"]["cards"][0]
    assert hw_card["revision_summary"]["unresolved"] == hw_exp["unresolved_revisions"] == 1
    assert "max_frequency" in hw_card["product"]["unknown_specifications"]
    assert any(
        spec["name"] == "base_frequency" and spec["value_status"] == "unknown"
        for spec in hw_card["product"]["specifications"]
    )

    # 3. Catalog software (E15-07, software_catalog): shared_catalog, editions distinct, unit_data excluded
    sw_view = steps["cat-sw-ready"]["view"]
    sw_exp = exp["step_expectations"]["cat-sw-ready"]
    assert sw_view["plane"] == sw_exp["plane"] == "shared_catalog"
    assert sw_view["collection"] == sw_exp["collection"] == "software_catalog"
    assert sw_view["content"]["unit_data"] == sw_exp["unit_data"] == "excluded"
    sw_card = sw_view["content"]["cards"][0]
    assert sw_card["counts"] == "catalog_only"
    assert len(sw_card["editions"]) == sw_exp["edition_count"] == 2
    assert sw_card["channel_summary"]["same_version_in_multiple_editions"] is True

    # 4. History (E15-10, user_data): late arrival & expired evidence withheld
    hist_view = steps["hist-ready"]["view"]
    hist_exp = exp["step_expectations"]["hist-ready"]
    assert hist_view["plane"] == "private_user_device"
    assert hist_view["collection"] == "user_data"
    entries = hist_view["content"]["timeline"]["entries"]
    assert len(entries) == hist_exp["entry_count"] == 2
    assert entries[0]["history_id"] == hist_exp["first_history_id"] == "h2"
    assert entries[0]["late_arrival"]["is_late"] is hist_exp["first_is_late"] is True
    assert entries[0]["evidence"]["raw_ref_status"] == hist_exp["first_raw_ref_status"] == "expired"
    assert entries[0]["evidence"]["raw_ref_id"] is None

    # 5. Consent (E15-18, user_data): passive_discovery vs compute_participation separated, zero dispatch
    consent_view = steps["consent-ready"]["view"]
    consent_exp = exp["step_expectations"]["consent-ready"]
    assert consent_view["plane"] == "private_user_device"
    assert consent_view["collection"] == "user_data"
    assert consent_view["workload_dispatch"]["emitted_count"] == consent_exp["workload_dispatch_emitted_count"] == 0
    assert consent_view["content"]["sections"]["passive_discovery"]["authorizes_work_execution"] is False
    assert consent_view["content"]["sections"]["compute_participation"]["opt_in_default_checked"] is False

    # 6. Export (E15-16, user_data): masked serials, CWE-1236 neutralization, receipt provenance
    export_view = steps["export-ready"]["view"]
    export_exp = exp["step_expectations"]["export-ready"]
    assert export_view["plane"] == "private_user_device"
    assert export_view["collection"] == "user_data"
    assert export_view["content"]["receipt_verified"] == []
    bundle = export_view["content"]["export_bundle"]
    assert bundle["receipt_provenance"]["raw_returned"] is export_exp["raw_returned"] is False
    assert bundle["receipt_provenance"]["masked_fields"] == export_exp["masked_fields"]
    assert bundle["receipt_provenance"]["formula_cells_neutralized"] == export_exp["formula_cells_neutralized"]
    assert "'=SUM(1,2)" in bundle["payload_text"]


def test_pending_slow_empty_denied_and_error_boundary_journey() -> None:
    journey_spec = _journey_by_id(CASES_DATA, "pending-slow-empty-error-journey")
    report = _evaluate_st01_journey(journey_spec)
    steps = {s["step_id"]: s for s in report["steps"]}
    step_expectations = journey_spec["expected"]["step_expectations"]

    assert set(step_expectations) == set(steps)
    for step_id, expected in step_expectations.items():
        snap = steps[step_id]["snapshot"]
        boundary = steps[step_id]["view"]["boundary"]
        assert snap["boundary_status"] == expected["boundary_status"], step_id
        assert snap["aria_busy"] is expected["aria_busy"], step_id
        assert snap["politeness"] == expected["politeness"], step_id
        assert snap["focus"] == expected["focus"], step_id
        assert boundary["code"] == expected["code"], step_id
        assert boundary["retryable"] is expected["retryable"], step_id


@pytest.mark.parametrize(
    "case", CASES_DATA["boundary_threshold_cases"], ids=lambda c: c["id"]
)
def test_boundary_threshold_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    boundary = journeys.resolve_boundary_state(**case["kwargs"])
    expected = case["expected"]
    assert boundary["status"] == expected["status"]
    assert boundary["aria_busy"] is expected["aria_busy"]
    assert boundary["announcement"]["aria_live"] == expected["politeness"]
    assert boundary["focus"] == expected["focus"]
    assert boundary["http_status"] == expected["http_status"]
    assert boundary["code"] == expected["code"]


def test_tenant_switch_isolation_and_stale_async_fencing() -> None:
    journey_spec = _journey_by_id(CASES_DATA, "tenant-switch-and-stale-async-journey")
    exp = journey_spec["expected"]
    report = _evaluate_st01_journey(journey_spec)
    steps = {s["step_id"]: s for s in report["steps"]}

    a_items = steps["tenant-a-inventory"]["view"]["content"]["items"]
    assert [row["display_name"] for row in a_items] == exp["tenant_a_display_names"]

    sw_ab = steps["switch-a-to-b"]["switch"]
    sw_ab_exp = exp["switch_a_to_b"]
    assert sw_ab["tenant_epoch"] == sw_ab_exp["tenant_epoch"] == 2
    assert list(sw_ab["private_cache_keys"]) == sw_ab_exp["private_cache_keys"] == []
    assert sw_ab["selected_key"] is sw_ab_exp["selected_key"] is None
    assert sw_ab_exp["shared_cache_contains"] in sw_ab["shared_cache_keys"]
    assert sw_ab["authorized"] is sw_ab_exp["authorized"] is True

    for stale_id in (
        "stale-epoch1-async",
        "stale-seq-async",
        "stale-tenant-mismatch-async",
    ):
        delivery = steps[stale_id]["async_delivery"]
        assert delivery["accepted"] is False, stale_id
        assert delivery["discarded"] is True, stale_id
        assert delivery["reason"] == "stale_epoch_or_tenant", stale_id
    assert len(report["discarded_stale_responses"]) == exp["discarded_stale_count"] == 3

    b_items = steps["tenant-b-inventory"]["view"]["content"]["items"]
    assert [row["display_name"] for row in b_items] == exp["tenant_b_display_names"]
    assert "Example Alpha Laptop" not in json.dumps(b_items)
    b_hist = steps["tenant-b-history"]["view"]["content"]["timeline"]["entries"]
    assert [entry["history_id"] for entry in b_hist] == exp["tenant_b_history_ids"]

    sw_bc = steps["switch-b-to-revoked-c"]["switch"]
    sw_bc_exp = exp["switch_b_to_c"]
    assert sw_bc["tenant_epoch"] == sw_bc_exp["tenant_epoch"] == 3
    assert list(sw_bc["private_cache_keys"]) == sw_bc_exp["private_cache_keys"] == []
    assert sw_bc["selected_key"] is sw_bc_exp["selected_key"] is None
    assert sw_bc["authorized"] is sw_bc_exp["authorized"] is False

    c_inv = steps["tenant-c-denied-inventory"]["view"]
    assert c_inv["boundary"]["status"] == exp["tenant_c_boundary_status"] == "denied"
    assert c_inv["boundary"]["announcement"]["aria_live"] == "assertive"
    assert c_inv["boundary"]["focus"] == "alert-region"
    assert len(c_inv["content"]["items"]) == exp["tenant_c_item_count"] == 0


def test_access_denial_and_consent_grant_with_export_journeys() -> None:
    deny_spec = _journey_by_id(CASES_DATA, "access-denial-journey")
    deny_report = _evaluate_st01_journey(deny_spec)
    deny_steps = {s["step_id"]: s for s in deny_report["steps"]}
    assert list(deny_steps) == deny_spec["expected"]["denied_steps"]
    for step_id, step in deny_steps.items():
        view = step["view"]
        assert view["boundary"]["status"] == deny_spec["expected"]["expected_boundary_status"], step_id
        assert view["boundary"]["announcement"]["aria_live"] == deny_spec["expected"]["expected_politeness"], step_id
        assert view["boundary"]["focus"] == deny_spec["expected"]["expected_focus"], step_id
        if "items" in view["content"]:
            assert view["content"]["items"] == [], step_id
        if "timeline" in view["content"]:
            assert view["content"]["timeline"] is None, step_id

    consent_spec = _journey_by_id(CASES_DATA, "consent-grant-and-export-journey")
    consent_report = _evaluate_st01_journey(consent_spec)
    assert consent_report["workload_dispatch_count"] == 0
    c_steps = {s["step_id"]: s for s in consent_report["steps"]}
    assert (
        c_steps["consent-grant-passive"]["view"]["boundary"]["status"]
        == consent_spec["expected"]["consent_boundary_status"]
    )
    assert (
        c_steps["export-json-masked"]["view"]["boundary"]["status"]
        == consent_spec["expected"]["export_boundary_status"]
    )
    exp_bundle = c_steps["export-json-masked"]["view"]["content"]["export_bundle"]
    assert exp_bundle["format"] == consent_spec["expected"]["export_format"]
    assert exp_bundle["raw_returned"] is consent_spec["expected"]["export_raw_returned"] is False
    assert export_model.verify_export_receipt(exp_bundle) == []


def test_pinned_snapshots_match_deterministically() -> None:
    actual_by_step: dict[str, dict[str, Any]] = {}
    for journey_spec in CASES_DATA["journeys"]:
        report = journeys.run_journey(CASES_DATA, journey_spec)
        for step in report["steps"]:
            if step["snapshot"] is not None:
                actual_by_step[step["step_id"]] = step["snapshot"]

    pinned = CASES_DATA["pinned_snapshots"]
    assert len(pinned) == 7
    for step_id, pinned_snap in pinned.items():
        assert step_id in actual_by_step
        diff = journeys.compare_masked_snapshots(actual_by_step[step_id], pinned_snap)
        assert diff == {"matched": True, "diff_count": 0, "diffs": []}, step_id


@pytest.mark.parametrize("case", CASES_DATA["snapshot_masking_cases"], ids=lambda c: c["id"])
def test_snapshot_masking_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    masked, summary = journeys.mask_snapshot_payload(
        case["input"], mask_timestamps=case["mask_timestamps"]
    )
    journeys.assert_snapshot_masked(masked, where=case["id"])
    for key, expected_val in case["expected_masked_values"].items():
        assert masked[key] == expected_val, key
    assert summary["stripped_keys"] == case["expected_stripped_keys"]
    for stripped_key in case["expected_stripped_keys"]:
        assert stripped_key not in masked
    assert summary["raw_returned"] is case["expected_raw_returned"]
    assert summary["redacted_text_count"] == case["expected_redacted_text_count"]


@pytest.mark.parametrize("case", CASES_DATA["snapshot_drift_cases"], ids=lambda c: c["id"])
def test_snapshot_drift_detection_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    pinned = CASES_DATA["pinned_snapshots"][case["pinned_snapshot_key"]]
    mutated = copy.deepcopy(pinned)
    for mutation in case["mutations"]:
        node: Any = mutated
        for part in mutation["path"][:-1]:
            node = node[part]
        node[mutation["path"][-1]] = mutation["value"]

    diff = journeys.compare_masked_snapshots(mutated, pinned)
    assert diff["matched"] is case["expected_matched"]
    assert diff["diff_count"] >= len(case["expected_diff_paths"])
    actual_paths = {entry["path"] for entry in diff["diffs"]}
    for expected_path in case["expected_diff_paths"]:
        assert expected_path in actual_paths


def test_browser_coverage_limits_preserved() -> None:
    cov_exp = CASES_DATA["browser_coverage_cases"]
    cov = journeys.evaluate_browser_coverage()
    assert cov["browser_engine"] == cov_exp["browser_engine"]
    assert cov["live_browser_verified"] is cov_exp["live_browser_verified"] is False
    assert cov["limits_preserved"] is cov_exp["limits_preserved"] is True
    assert cov["exercised_count"] == cov_exp["exercised_count"] == 7
    assert cov["unexercised_count"] == cov_exp["unexercised_count"] == 6
    assert cov["exercised"] == cov_exp["expected_exercised"]
    assert [u["capability"] for u in cov["unexercised"]] == cov_exp["expected_unexercised"]

    # Partial offline run still preserves unexercised reasons for skipped offline checks.
    partial = journeys.evaluate_browser_coverage(
        exercised_capabilities=["route_and_plane_classification"]
    )
    assert partial["exercised"] == ["route_and_plane_classification"]
    assert partial["exercised_count"] == 1
    assert partial["unexercised_count"] == 12


def test_fixtures_docs_and_matrix_never_mutated_by_replays() -> None:
    cases_snapshot = copy.deepcopy(CASES_DATA)
    controls_snapshot = copy.deepcopy(CONTROLS_DATA)
    parent_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA)
    disk_bytes_before = {
        path: path.read_bytes()
        for path in (
            ST01_CASES_PATH,
            ST01_CONTROLS_PATH,
            PARENT_FIXTURE_PATH,
            CONTRACT_DOC_PATH,
            PLATFORM_MATRIX_PATH,
        )
    }

    for journey_spec in CASES_DATA["journeys"]:
        _evaluate_st01_journey(journey_spec)
    _ = build_contract_verification_report()

    assert CASES_DATA == cases_snapshot
    assert CONTROLS_DATA == controls_snapshot
    assert PARENT_FIXTURE_DATA == parent_snapshot
    for path, raw in disk_bytes_before.items():
        assert path.read_bytes() == raw, f"file mutated during replay: {path}"


# --- 3. ST01 Negative controls ----------------------------------------------


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["journey_security_controls"], ids=lambda c: c["id"]
)
def test_negative_controls_journey_security(ctrl: dict[str, Any]) -> None:
    assert _evaluate_journey_security_control(ctrl) is True


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["snapshot_masking_controls"], ids=lambda c: c["id"]
)
def test_negative_controls_snapshot_masking(ctrl: dict[str, Any]) -> None:
    assert _evaluate_snapshot_masking_control(ctrl) is True


@pytest.mark.parametrize(
    "ctrl",
    CONTROLS_DATA["tenant_switch_and_async_fencing_controls"],
    ids=lambda c: c["id"],
)
def test_negative_controls_tenant_switch_and_async_fencing(ctrl: dict[str, Any]) -> None:
    assert _evaluate_tenant_switch_control(ctrl) is True


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["contract_validation_controls"], ids=lambda c: c["id"]
)
def test_negative_controls_contract_validation(ctrl: dict[str, Any]) -> None:
    assert _evaluate_contract_validation_control(ctrl) is True


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"]
)
def test_negative_controls_fixture_loader_and_backend(ctrl: dict[str, Any]) -> None:
    assert _evaluate_fixture_loader_control(ctrl) is True


# --- 4. Package-specific invariants & edge verification ---------------------


def test_invariant_every_unexercised_browser_capability_rejected_if_claimed() -> None:
    """Falsifying any of the 6 live-browser/assistive-device capabilities fails closed."""
    cov_exp = CASES_DATA["browser_coverage_cases"]
    for unexercised_cap in cov_exp["expected_unexercised"]:
        with pytest.raises(journeys.JourneySecurityError) as exc_info:
            journeys.evaluate_browser_coverage(
                claimed_exercised_override=[unexercised_cap]
            )
        assert exc_info.value.code == "browser_coverage_limit_misrepresented"
        assert exc_info.value.http_status == 400


def test_invariant_snapshot_comparison_detects_missing_extra_length_and_type_diffs() -> None:
    baseline = {"boundary_status": "ready", "items": [{"a": 1}]}

    diff_missing = journeys.compare_masked_snapshots({}, baseline)
    assert diff_missing["matched"] is False
    assert any(d["path"] == "$.boundary_status" and d["actual"] == "<missing>" for d in diff_missing["diffs"])

    diff_extra = journeys.compare_masked_snapshots({**baseline, "extra": True}, baseline)
    assert diff_extra["matched"] is False
    assert any(d["path"] == "$.extra" and d["expected"] == "<missing>" for d in diff_extra["diffs"])

    diff_len = journeys.compare_masked_snapshots({"boundary_status": "ready", "items": []}, baseline)
    assert diff_len["matched"] is False
    assert any(d["path"] == "$.items.length" for d in diff_len["diffs"])

    diff_type = journeys.compare_masked_snapshots({"boundary_status": 200, "items": [{"a": 1}]}, baseline)
    assert diff_type["matched"] is False
    assert any(d["path"] == "$.boundary_status" for d in diff_type["diffs"])


def test_invariant_export_revocation_invalidation_and_clock_advance() -> None:
    backend, session, tenant_a = _new_tenant_a_session()

    # Positive clock advance updates now_epoch and now_utc deterministically.
    start_epoch = backend.now_epoch
    updated_utc = backend.advance_clock(60)
    assert backend.now_epoch == start_epoch + 60
    assert updated_utc == "2026-03-10T00:01:05Z"

    # Revoking export before download fails closed.
    with pytest.raises(export_model.ExportSecurityError) as exc_rev:
        session.navigate_export(
            action="request_and_download",
            action_params={
                "export_id": "exp_synthetic_st02_revoked",
                "selected_fields": ["selection_key", "display_name"],
                "revoke_before_download": True,
            },
        )
    assert exc_rev.value.code == "export_revoked"

    # Invalidating export for deleted record fails closed.
    with pytest.raises(export_model.ExportSecurityError) as exc_inv:
        session.navigate_export(
            action="request_and_download",
            action_params={
                "export_id": "exp_synthetic_st02_invalidated",
                "selected_fields": ["selection_key", "display_name"],
                "invalidate_selection_key": "dev_0123456789abcdef0123456789abcde1",
            },
        )
    assert exc_inv.value.code == "export_invalidated"

    # Expiring export via clock advance fails closed.
    with pytest.raises(export_model.ExportSecurityError) as exc_exp:
        session.navigate_export(
            action="request_and_download",
            action_params={
                "export_id": "exp_synthetic_st02_expired",
                "selected_fields": ["selection_key", "display_name"],
                "expires_at": "2026-03-10T00:02:00Z",
                "advance_seconds": 120,
            },
        )
    assert exc_exp.value.code == "export_expired"

    # Downgrading actor scope to empty before download fails closed.
    downgraded_actor = {**tenant_a["actor_admin"], "scopes": ["tenant:read"]}
    with pytest.raises(export_model.ExportSecurityError) as exc_down:
        session.navigate_export(
            action="request_and_download",
            action_params={
                "export_id": "exp_synthetic_st02_downgraded",
                "selected_fields": ["selection_key", "display_name"],
                "downgrade_actor": downgraded_actor,
            },
        )
    assert exc_down.value.code == "export_access_revoked"


def test_invariant_history_null_observed_at_placed_last_and_disagreement_preserved() -> None:
    """History preserves null observed_at at end and non-coerced same-time disagreements."""
    journey_spec = _journey_by_id(CASES_DATA, "full-six-domain-journey")
    report = journeys.run_journey(CASES_DATA, journey_spec)
    hist_view = {s["step_id"]: s["view"] for s in report["steps"]}["hist-ready"]
    entries = hist_view["content"]["timeline"]["entries"]
    assert entries[0]["observed_at"] == "2026-02-28T08:00:00Z"
    assert entries[1]["observed_at"] == "2026-03-01T10:00:00Z"

    # Inject a synthetic record with null observed_at -> explicit unknown observed time, placed last.
    backend, session, _ = _new_tenant_a_session()
    payload = copy.deepcopy(CASES_DATA["tenants"]["tenant_a"]["history_payload"])
    null_obs_rec = copy.deepcopy(payload["device"]["records"][1])
    null_obs_rec.update(
        {
            "history_id": "h-null-obs",
            "attribute": "cpu.cores",
            "value": 16,
            "source": "osquery",
            "source_record_id": "osq-rec-null-obs",
            "observed_at": None,
            "ingested_at": "2026-03-09T23:59:00Z",
            "status": "unverified",
            "confidence_tier": "unverified",
        }
    )
    payload["device"]["records"].append(null_obs_rec)
    res = session.navigate_history(
        selection_key="dev_0123456789abcdef0123456789abcde1",
        override_payload=payload,
    )
    out_entries = res["content"]["timeline"]["entries"]
    assert out_entries[-1]["history_id"] == "h-null-obs"
    assert out_entries[-1]["observed_at"] is None
    assert backend.dispatch_sink.count == 0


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
    assert report["live_browser_verified"] is False
    assert report["browser_limits_preserved"] is True
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["domains_verified"] == list(EXPECTED_SIX_DOMAINS)

    assert report["exercised"] == {
        "st01_journeys": 5,
        "st01_boundary_threshold_cases": 7,
        "st01_snapshot_masking_cases": 2,
        "st01_snapshot_drift_cases": 2,
        "st01_pinned_snapshots": 7,
        "st01_negative_controls": 37,
        "parent_t01_journeys": 4,
        "parent_t01_negative_controls": 8,
        "offline_browser_capabilities_exercised": 7,
        "offline_browser_capabilities_unexercised": 6,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 10
    assert {item["status"] for item in unexercised} == {"not_run", "unknown", "not_supported"}

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["capability"]
        assert item["layer"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
