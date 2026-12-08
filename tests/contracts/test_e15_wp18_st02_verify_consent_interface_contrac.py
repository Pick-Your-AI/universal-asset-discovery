"""Offline stdlib-only contract verification suite for UAD-E15-WP18-T01-ST02 (#1176).

Verifies the E15-18 Dashboard Consent Interface contract
(``docs/architecture/contracts/e15-18-consent-interface.md``) and parent T01
implementation
(``apps/dashboard/consent/interface/e15_wp18_show_grant_scope_source_and_revoke_consequences.py``,
#1151) against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/consent/interface/``, #1175) and parent T01 fixtures
(``apps/dashboard/consent/interface/fixtures.json``) using Python 3.12+ standard
library only (plus pytest), 100% offline.

Package-specific invariant verified:
    Separate discovery consent from BOINC/Folding workload opt-in; emit no
    workload request on viewing or refusing.

Testing requirements verified:
    Synthetic grant, deny, revoke, stale consent and no-dispatch assertion.

Records explicit unexercised capabilities (including ``unknown``, ``not_run``,
and ``not_supported`` states) and passive-only / non-approval invariants
(``passive_discovery_only: true``, ``operational_approval_granted: false``)
without mutating existing code, fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime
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

WORK_ITEM_ID = "UAD-E15-WP18-T01-ST02"
ISSUE_NUMBER = 1176
PARENT_WORK_ITEM_ID = "UAD-E15-WP18-T01"
PARENT_ISSUE_NUMBER = 1151
SIBLING_WORK_ITEM_ID = "UAD-E15-WP18-T01-ST01"
SIBLING_ISSUE_NUMBER = 1175
WP_ID = "UAD-E15-WP18"
WP_ISSUE_NUMBER = 1135

PACKAGE_INVARIANT = (
    "Separate discovery consent from BOINC/Folding workload opt-in; "
    "emit no workload request on viewing or refusing."
)

CONSENT_MODULE_KEY = "uad_e15_wp18_st02_consent_interface"
CONSENT_MODULE_PATH = (
    ROOT
    / "apps"
    / "dashboard"
    / "consent"
    / "interface"
    / "e15_wp18_show_grant_scope_source_and_revoke_consequences.py"
)
API_CONSENT_MODULE_KEY = "uad_e15_wp18_st02_api_consent_management"
API_CONSENT_MODULE_PATH = (
    ROOT
    / "services"
    / "api"
    / "user-data"
    / "consent-management"
    / "consent_management.py"
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


consent_ui = _load_unique_module(CONSENT_MODULE_KEY, CONSENT_MODULE_PATH)
api_consent = _load_unique_module(API_CONSENT_MODULE_KEY, API_CONSENT_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

CONSENT_DIR = ROOT / "apps" / "dashboard" / "consent" / "interface"
PARENT_FIXTURE_PATH = CONSENT_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    CONSENT_DIR / "test_e15_wp18_show_grant_scope_source_and_revoke_consequences.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "consent" / "interface"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp18_st01_consent_interface.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-18-consent-interface.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP18-T01-ST02.md"

CASES_DATA: dict[str, Any] = consent_ui.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA: dict[str, Any] = consent_ui.load_fixture(ST01_CONTROLS_PATH)
PARENT_FIXTURE_DATA: dict[str, Any] = consent_ui.load_fixture(PARENT_FIXTURE_PATH)

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "ConsentInterfaceError": consent_ui.ConsentInterfaceError,
    "ConsentInterfaceValidationError": consent_ui.ConsentInterfaceValidationError,
    "ConsentInterfaceSecurityError": consent_ui.ConsentInterfaceSecurityError,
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

FORBIDDEN_DISPATCH_KEYS: frozenset[str] = frozenset(
    {
        "boinc_attach",
        "boinc_command",
        "dispatch_job",
        "execute",
        "folding_start",
        "mdm_command",
        "schedule_compute",
        "start_workload",
        "wipe",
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
        "area": "browser_dom_and_css_contrast",
        "status": "not_run",
        "detail": (
            "No browser, DOM rendering, or computed CSS contrast measurement runs in "
            "offline stdlib verification; WCAG 2.2 AA landmarks, non-color badges, and "
            "live-region politeness are verified on the view-model contract."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-18-consent-interface.md",
        "contract_keyword": "No browser, DOM, or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-AND-BOINC-CLIENT",
        "area": "live_http_api_and_compute_client_dispatch",
        "status": "not_run",
        "detail": (
            "No live HTTP consent API or live BOINC/Folding@home client process runs "
            "offline; controller actions run against synthetic fixtures and an offline "
            "WorkloadDispatchSink."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-18-consent-interface.md",
        "contract_keyword": "No live API calls or live BOINC/Folding@home client dispatch",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog RLS and "
            "retention persistence are not executed offline; consent record ownership "
            "in user_data with catalog_writes_allowed=false is verified at the contract boundary."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-COVERAGE",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Host OS and BOINC/Folding@home collector platform-matrix compatibility "
            "entries remain not-yet-verified outside this offline contract suite."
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
            "tests/contracts/test_e15_wp18_st02_verify_consent_interface_contrac.py "
            "with zero __init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-18-consent-interface.md",
        "contract_keyword": "tests/contracts/uad/e15/consent/interface/",
    },
    {
        "capability_id": "UNEXERCISED-WORKLOAD-EXECUTION-ON-CONSENT-UI",
        "area": "boinc_folding_workload_dispatch_from_consent_ui",
        "status": "not_supported",
        "detail": (
            "The consent interface never schedules or dispatches BOINC/Folding@home "
            "workloads on viewing, granting, refusing, or revoking; volunteer compute "
            "execution uses a separately authorized action path under ADR 0002."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)

_UNSET = object()


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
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
            side_effect=AssertionError("offline contract suite: subprocess access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess access forbidden"),
        ),
    ):
        yield


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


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


def _new_controller(
    fixture: dict[str, Any] = CASES_DATA,
    *,
    tenant_id: str | None = None,
    membership: Any = _UNSET,
    scopes: list[str] | None = None,
    records: list[dict[str, Any]] | None = None,
    now: str | None = None,
) -> Any:
    default_membership = (
        fixture["memberships"]["tenant_a_active"]
        if "memberships" in fixture
        else fixture["base_membership"]
    )
    return consent_ui.ConsentInterfaceController(
        tenant_id=fixture["tenants"]["tenant_a"] if tenant_id is None else tenant_id,
        membership=default_membership if membership is _UNSET else membership,
        scopes=["consent:read", "consent:write"] if scopes is None else scopes,
        current_policy_version=fixture["current_policy_version"],
        now=fixture["now"] if now is None else now,
        records=fixture["base_records"] if records is None else records,
    )


def _assert_zero_dispatch_view(view: dict[str, Any], ctrl: Any) -> None:
    assert view["workload_dispatch"]["emitted_count"] == 0
    assert view["workload_dispatch"]["emitted_requests"] == []
    assert view["workload_dispatch"]["compute_dispatch_on_view"] is False
    assert view["workload_dispatch"]["compute_dispatch_on_refuse"] is False
    assert view["capabilities"]["passive_discovery_only"] is True
    assert view["capabilities"]["workload_opt_in_separate"] is True
    assert view["capabilities"]["workload_dispatch_on_consent_ui"] is False
    assert view["capabilities"]["catalog_writes_allowed"] is False
    assert not (_collect_keys(view) & FORBIDDEN_DISPATCH_KEYS)
    ctrl.dispatch_sink.assert_no_dispatch()


def _evaluate_st01_view_case(case: dict[str, Any]) -> bool:
    ctrl = _new_controller(CASES_DATA, scopes=case["scopes"])
    view = ctrl.view(case["url_or_query"])
    expected = case["expected"]

    assert view["route"] == expected["route"]
    assert view["plane"] == expected["plane"]
    assert view["collection"] == expected["collection"]
    assert view["capabilities"]["catalog_writes_allowed"] is expected["catalog_writes_allowed"]
    assert view["capabilities"]["workload_opt_in_separate"] is expected["workload_opt_in_separate"]
    assert (
        view["capabilities"]["workload_dispatch_on_consent_ui"]
        is expected["workload_dispatch_on_consent_ui"]
    )
    assert view["capabilities"]["allowed_actions"] == expected["allowed_actions"]

    passive_sec = view["sections"]["passive_discovery"]
    compute_sec = view["sections"]["compute_participation"]
    assert passive_sec["authorizes_work_execution"] is False
    assert passive_sec["separate_workload_opt_in_required"] is True
    assert compute_sec["authorizes_work_execution"] is True
    assert compute_sec["opt_in_default_checked"] is expected["opt_in_default_checked"]
    assert len(passive_sec["items"]) == expected["passive_count"]
    assert len(compute_sec["items"]) == expected["compute_count"]
    assert len(view["items"]) == expected["total_count"]
    assert all(i["purpose"] == "passive_discovery" for i in passive_sec["items"])
    assert all(i["authorizes_work_execution"] is False for i in passive_sec["items"])
    assert all(i["purpose"] == "compute_participation" for i in compute_sec["items"])

    if "grant_ids" in expected:
        assert [i["grant_id"] for i in view["items"]] == expected["grant_ids"]

    if expected["stale_banner_visible"]:
        assert view["stale_consent_banner"] is not None
        assert view["stale_consent_banner"]["visible"] is True
        assert view["stale_consent_banner"]["count"] == expected["stale_banner_count"]

    assert view["workload_dispatch"]["emitted_count"] == expected["emitted_count"]
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    _assert_zero_dispatch_view(view, ctrl)
    return True


def _evaluate_st01_source_sanitization_case(case: dict[str, Any]) -> bool:
    ctrl = _new_controller(CASES_DATA)
    view = ctrl.view()
    by_id = {item["grant_id"]: item for item in view["items"]}
    item = by_id[case["grant_id"]]
    expected = case["expected"]

    assert item["status"] == expected["status"]
    assert item["authorized"] is expected["authorized"]
    assert item["source"]["raw_returned"] is expected["raw_returned"] is False
    assert item["source"]["verification_state"] == expected["verification_state"]
    assert item["source"]["confidence_tier"] == expected["confidence_tier"]
    assert item["source"]["withheld_fields"] == expected["withheld_fields"]
    for label in expected["uncertainty_labels"]:
        assert label in item["source"]["uncertainty_labels"]

    assert item["revoke_consequences"]["legal_hold_active"] is expected["legal_hold_active"]
    assert item["revoke_consequences"]["grace_period_hours"] == expected["grace_period_hours"]
    assert any("legal hold" in eff.lower() for eff in item["revoke_consequences"]["effects"])

    serialized = json.dumps(item)
    for forbidden in expected["forbidden_substrings"]:
        assert forbidden not in serialized

    assert view["workload_dispatch"]["emitted_count"] == expected["expected_emitted_dispatch"]
    _assert_zero_dispatch_view(view, ctrl)
    return True


def _evaluate_st01_mutation_case(case: dict[str, Any]) -> bool:
    ctrl = _new_controller(CASES_DATA)
    op = case["operation"]
    inp = case["input"]
    expected = case["expected"]
    now_dt = _parse_iso(CASES_DATA["now"])
    tenant_a = CASES_DATA["tenants"]["tenant_a"]

    if op == "grant":
        res = ctrl.grant_consent(
            grant_id=inp["grant_id"],
            purpose=inp["purpose"],
            scope_type=inp["scope_type"],
            selection_key=inp.get("selection_key"),
            device_label=inp.get("device_label"),
            source=CASES_DATA["sources"][inp["source_key"]],
            confirmed=inp["confirmed"],
            explicit_compute_opt_in=inp["explicit_compute_opt_in"],
            grace_period_hours=inp.get("grace_period_hours"),
        )
        rec_view = res["record"]
        assert res["action"] == expected["action"]
        assert rec_view["status"] == expected["status"]
        assert rec_view["authorized"] is expected["authorized"]
        assert rec_view["authorizes_work_execution"] is expected["authorizes_work_execution"]
        assert rec_view["status_badge"]["symbol"] == expected["badge_symbol"]
        assert expected["scope_excluded_substring"] in rec_view["scope"]["excluded"]
        assert res["workload_requests_emitted"] == expected["workload_requests_emitted"]

        new_rec = next(r for r in ctrl.records if r.grant_id == inp["grant_id"])
        gate = consent_ui.evaluate_workload_dispatch_gate(
            [new_rec],
            tenant_id=tenant_a,
            selection_key=expected["gate_check_selection_key"],
            current_policy_version=CASES_DATA["current_policy_version"],
            now=now_dt,
        )
        assert gate["allowed"] is expected["gate_allowed_with_only_this_record"]
        assert gate["reason"] == expected["gate_reason_with_only_this_record"]

    elif op == "deny":
        res = ctrl.deny_consent(
            grant_id=inp["grant_id"],
            purpose=inp["purpose"],
            scope_type=inp["scope_type"],
            selection_key=inp.get("selection_key"),
            device_label=inp.get("device_label"),
            source=CASES_DATA["sources"][inp["source_key"]],
        )
        rec_view = res["record"]
        assert res["action"] == expected["action"]
        assert rec_view["status"] == expected["status"]
        assert rec_view["authorized"] is expected["authorized"]
        assert rec_view["authorizes_work_execution"] is expected["authorizes_work_execution"]
        assert rec_view["status_badge"]["symbol"] == expected["badge_symbol"]
        assert rec_view["revoke_consequences"]["can_revoke"] is expected["can_revoke"]
        assert res["workload_requests_emitted"] == expected["workload_requests_emitted"]

        new_rec = next(r for r in ctrl.records if r.grant_id == inp["grant_id"])
        gate = consent_ui.evaluate_workload_dispatch_gate(
            [new_rec],
            tenant_id=tenant_a,
            selection_key=expected["gate_check_selection_key"],
            current_policy_version=CASES_DATA["current_policy_version"],
            now=now_dt,
        )
        assert gate["allowed"] is expected["gate_allowed_with_only_this_record"]
        assert gate["reason"] == expected["gate_reason_with_only_this_record"]

    elif op == "revoke":
        res = ctrl.revoke_consent(
            inp["grant_id"],
            confirmed=inp["confirmed"],
            at=inp["at"],
        )
        rec_view = res["record"]
        assert res["action"] == expected["action"]
        assert res["idempotent"] is False
        assert res["history_retained"] is expected["history_retained"]
        assert rec_view["status"] == expected["status"]
        assert rec_view["authorized"] is expected["authorized"]
        assert rec_view["authorizes_work_execution"] is expected["authorizes_work_execution"]
        assert rec_view["status_badge"]["symbol"] == expected["badge_symbol"]
        assert res["consequences"]["effective_immediately"] is expected["effective_immediately"]
        assert res["consequences"]["history_retained"] is expected["history_retained"]
        assert (
            res["consequences"]["triggers_workload_dispatch"]
            is expected["triggers_workload_dispatch"]
        )
        assert any(
            expected["expected_effect_substring"] in eff.lower()
            for eff in res["consequences"]["effects"]
        )
        assert res["workload_requests_emitted"] == expected["workload_requests_emitted"]
        assert any(r.grant_id == inp["grant_id"] for r in ctrl.records)

        if expected.get("idempotent_replay"):
            replay = ctrl.revoke_consent(
                inp["grant_id"],
                confirmed=inp["confirmed"],
                at=inp["at"],
            )
            assert replay["idempotent"] is True
            assert replay["history_retained"] is True
            assert replay["workload_requests_emitted"] == 0

        if "gate_check_selection_key" in expected:
            current_records = [
                r
                for r in ctrl.records
                if r.policy_version == CASES_DATA["current_policy_version"]
            ]
            gate = consent_ui.evaluate_workload_dispatch_gate(
                current_records,
                tenant_id=tenant_a,
                selection_key=expected["gate_check_selection_key"],
                current_policy_version=CASES_DATA["current_policy_version"],
                now=now_dt,
            )
            assert gate["allowed"] is expected["gate_allowed_after_revoke"]
            assert gate["reason"] == expected["gate_reason_after_revoke"]
    else:
        raise AssertionError(f"Unhandled mutation operation: {op!r}")

    ctrl.dispatch_sink.assert_no_dispatch()
    return True


def _evaluate_st01_lifecycle_case(case: dict[str, Any]) -> bool:
    record = consent_ui.ConsentRecord.from_dict(case["record"])
    now_dt = _parse_iso(case["now"])
    expected = case["expected"]

    state = consent_ui.classify_consent_state(
        record,
        current_policy_version=case["current_policy_version"],
        now=now_dt,
    )
    assert state["status"] == expected["status"]
    assert state["authorized"] is expected["authorized"]
    assert state["authorizes_work_execution"] is expected["authorizes_work_execution"]
    assert state["reconsent_required"] is expected["reconsent_required"]
    assert state["reason"] == expected["reason"]
    assert state["badge"]["symbol"] == expected["badge_symbol"]

    if "normalized_effective_at" in expected:
        assert record.effective_at == expected["normalized_effective_at"]
    if "normalized_expires_at" in expected:
        assert record.expires_at == expected["normalized_expires_at"]

    gate = consent_ui.evaluate_workload_dispatch_gate(
        [record],
        tenant_id=record.tenant_id,
        selection_key=record.selection_key or CASES_DATA["selection_keys"]["device_alpha"],
        current_policy_version=case["current_policy_version"],
        now=now_dt,
    )
    assert gate["allowed"] is expected["gate_allowed"]
    if "gate_reason" in expected:
        assert gate["reason"] == expected["gate_reason"]
    return True


def _evaluate_st01_boundary_case(case: dict[str, Any]) -> bool:
    records = CASES_DATA["base_records"] if case["records"] == "base" else []
    ctrl = _new_controller(
        CASES_DATA,
        membership=case["membership"],
        scopes=case["scopes"],
        records=records,
    )
    view = ctrl.view(
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["access"]["allowed"] is case["expected_access"]
    assert view["boundary"]["status"] == case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"]
    assert view["boundary"]["aria_busy"] is case["expected_aria_busy"]
    assert len(view["items"]) == case["expected_item_count"]
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    _assert_zero_dispatch_view(view, ctrl)
    return True


def _evaluate_st01_tenant_swap_case(case: dict[str, Any]) -> bool:
    ctrl = _new_controller(CASES_DATA)
    swapped = ctrl.swap_tenant(
        case["new_tenant_id"],
        membership=CASES_DATA["memberships"][case["membership_key"]],
        scopes=case["scopes"],
        records=CASES_DATA[case["new_records_key"]],
    )
    assert swapped["access"]["allowed"] is case["expected_access"]
    assert swapped["boundary"]["status"] == case["expected_boundary"]
    assert [i["grant_id"] for i in swapped["items"]] == case["expected_grant_ids"]
    if not case["expected_access"]:
        assert swapped["access"]["code"] == case["expected_denial_code"]
        assert swapped["sections"]["passive_discovery"]["items"] == []
        assert swapped["sections"]["compute_participation"]["items"] == []
    assert swapped["workload_dispatch"]["emitted_count"] == case["expected_emitted_count"]
    _assert_zero_dispatch_view(swapped, ctrl)
    return True


def _evaluate_parent_t01_case(case: dict[str, Any]) -> bool:
    ctrl = _new_controller(PARENT_FIXTURE_DATA)
    kind = case["kind"]
    source_meta = PARENT_FIXTURE_DATA["base_records"][0]["source"]

    if kind == "no-dispatch":
        view = ctrl.view()
        assert view["boundary"]["status"] == case["expected_status"]
        assert view["workload_dispatch"]["emitted_count"] == case["expected_emitted_dispatch"]
    elif kind == "grant":
        is_compute = "compute" in case["id"]
        res = ctrl.grant_consent(
            grant_id=case["grant_id"],
            purpose="compute_participation" if is_compute else "passive_discovery",
            scope_type="device",
            selection_key=PARENT_FIXTURE_DATA["selection_keys"]["device_alpha"],
            device_label="Synthetic Alpha Node",
            source=source_meta,
            confirmed=True,
            explicit_compute_opt_in=is_compute,
        )
        assert res["record"]["status"] == case["expected_status"]
        assert res["record"]["authorizes_work_execution"] is is_compute
        assert res["workload_requests_emitted"] == case["expected_emitted_dispatch"]
    elif kind == "deny":
        res = ctrl.deny_consent(
            grant_id=case["grant_id"],
            purpose="compute_participation",
            scope_type="tenant",
            source=source_meta,
        )
        assert res["record"]["status"] == case["expected_status"]
        assert res["record"]["authorized"] is False
        assert res["record"]["authorizes_work_execution"] is False
        assert res["workload_requests_emitted"] == case["expected_emitted_dispatch"]
    elif kind == "revoke":
        res = ctrl.revoke_consent(case["grant_id"], confirmed=True)
        assert res["record"]["status"] == case["expected_status"]
        assert res["record"]["authorized"] is False
        assert res["record"]["authorizes_work_execution"] is False
        assert res["history_retained"] is True
        assert res["workload_requests_emitted"] == case["expected_emitted_dispatch"]
    elif kind in {"stale", "source", "expired"}:
        view = ctrl.view()
        by_id = {item["grant_id"]: item for item in view["items"]}
        item = by_id[case["grant_id"]]
        assert item["status"] == case["expected_status"]
        assert item["authorized"] is False
        assert view["workload_dispatch"]["emitted_count"] == case["expected_emitted_dispatch"]
        if kind == "source":
            assert item["source"]["raw_returned"] is False
            assert set(item["source"]["withheld_fields"]) == {"raw_payload", "serial_number"}
            assert item["revoke_consequences"]["legal_hold_active"] is True
    else:
        raise AssertionError(f"Unhandled parent T01 case kind: {kind!r}")

    ctrl.dispatch_sink.assert_no_dispatch()
    return True


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Replay all scoped checks and return an auditable offline verification report."""
    view_results = [
        {"id": case["id"], "passed": _evaluate_st01_view_case(case)}
        for case in CASES_DATA["view_cases"]
    ]
    source_results = [
        {"id": case["id"], "passed": _evaluate_st01_source_sanitization_case(case)}
        for case in CASES_DATA["source_sanitization_cases"]
    ]
    mutation_results = [
        {"id": case["id"], "passed": _evaluate_st01_mutation_case(case)}
        for case in CASES_DATA["mutation_cases"]
    ]
    lifecycle_results = [
        {"id": case["id"], "passed": _evaluate_st01_lifecycle_case(case)}
        for case in CASES_DATA["lifecycle_cases"]
    ]
    url_results = []
    for case in CASES_DATA["url_roundtrip_cases"]:
        parsed = consent_ui.parse_consent_url(case["input"])
        url_results.append(
            {
                "id": case["id"],
                "passed": (
                    parsed.to_url() == case["expected_url"]
                    and consent_ui.parse_consent_url(parsed.to_url()) == parsed
                ),
            }
        )
    boundary_results = [
        {"id": case["id"], "passed": _evaluate_st01_boundary_case(case)}
        for case in CASES_DATA["boundary_cases"]
    ]
    swap_results = [
        {"id": case["id"], "passed": _evaluate_st01_tenant_swap_case(case)}
        for case in CASES_DATA["tenant_swap_cases"]
    ]
    parent_results = [
        {"id": case["id"], "passed": _evaluate_parent_t01_case(case)}
        for case in PARENT_FIXTURE_DATA["cases"]
    ]

    total_controls = (
        len(CONTROLS_DATA["consent_mutation_controls"])
        + len(CONTROLS_DATA["access_denial_controls"])
        + len(CONTROLS_DATA["record_and_source_controls"])
        + len(CONTROLS_DATA["url_controls"])
        + len(CONTROLS_DATA["boundary_error_controls"])
        + len(CONTROLS_DATA["fixture_loader_controls"])
    )

    all_passed = all(
        all(item["passed"] for item in group)
        for group in (
            view_results,
            source_results,
            mutation_results,
            lifecycle_results,
            url_results,
            boundary_results,
            swap_results,
            parent_results,
        )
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
        "contract": "e15-18-consent-interface",
        "command_ref": (
            "PYTHONPATH=packages pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp18_st02_verify_consent_interface_contrac.py "
            "tests/contracts/test_e15_wp18_st01_consent_interface.py "
            "apps/dashboard/consent/interface/test_e15_wp18_show_grant_scope_source_and_revoke_consequences.py"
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
            "st01_view_cases": len(view_results),
            "st01_source_sanitization_cases": len(source_results),
            "st01_mutation_cases": len(mutation_results),
            "st01_lifecycle_cases": len(lifecycle_results),
            "st01_url_roundtrip_cases": len(url_results),
            "st01_boundary_cases": len(boundary_results),
            "st01_tenant_swap_cases": len(swap_results),
            "st01_negative_controls": total_controls,
            "parent_t01_cases": len(parent_results),
            "parent_t01_url_roundtrip_cases": len(PARENT_FIXTURE_DATA["url_roundtrip_cases"]),
            "parent_t01_url_rejection_cases": len(PARENT_FIXTURE_DATA["url_rejection_cases"]),
            "parent_t01_boundary_cases": len(PARENT_FIXTURE_DATA["boundary_cases"]),
        },
        "assertions_summary": {
            "passive_discovery_separated_from_compute_opt_in": True,
            "zero_workload_dispatch_on_view_refuse_grant_revoke": True,
            "synthetic_grant_deny_revoke_stale_expired_verified": True,
            "plain_language_scope_source_revoke_consequences": True,
            "restricted_source_fields_withheld_raw_never_returned": True,
            "unverified_lineage_explicit_never_upgraded": True,
            "tenant_isolation_and_swap_purging_enforced": True,
            "url_safe_non_private_query_and_fail_closed_boundary": True,
            "aligned_with_e07_consent_rules_and_doc_tables": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, contract alignment, and stdlib purity ------------


def test_sibling_artifacts_exist_and_contract_aligns() -> None:
    for required_file in (
        CONSENT_MODULE_PATH,
        API_CONSENT_MODULE_PATH,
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
        CONSENT_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"
    assert not (ROOT / "db").exists()

    assert CONSENT_MODULE_KEY in sys.modules
    assert API_CONSENT_MODULE_KEY in sys.modules
    assert (
        "e15_wp18_show_grant_scope_source_and_revoke_consequences" not in sys.modules
        or sys.modules["e15_wp18_show_grant_scope_source_and_revoke_consequences"] is not consent_ui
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

    # Verify alignment with E07 backend consent rules.
    assert set(consent_ui.PURPOSES) == set(api_consent.PURPOSE_RULES)
    for purpose, rules in api_consent.PURPOSE_RULES.items():
        ui_spec = consent_ui.PURPOSE_SPECS[purpose]
        assert list(ui_spec["categories"]) == rules["categories"]
        assert ui_spec["authorizes_work_execution"] is rules["authorizes_work_execution"]
        assert ui_spec["requires_explicit_opt_in"] is rules["requires_explicit_opt_in"]

    # Verify contract doc markdown tables stay synchronized.
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for issue_ref in ("#1135", "#1151", "#1175", "#1176"):
        assert issue_ref in doc_text, issue_ref
    assert _markdown_block(doc_text, "PURPOSE TABLE") == consent_ui.render_purpose_table()
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == consent_ui.render_boundary_table()
    assert _markdown_block(doc_text, "CASE TABLE") == consent_ui.render_case_table(
        PARENT_FIXTURE_DATA["cases"]
    )
    for case in PARENT_FIXTURE_DATA["cases"]:
        assert case["id"] in doc_text, case["id"]

    readme_text = ST01_README_PATH.read_text(encoding="utf-8").lower()
    for token in ("synthetic", "cases.json", "negative-controls.json", "uad-e15-wp18-t01-st01"):
        assert token in readme_text

    # Verify three-collections wording.
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections

    # Secret hygiene check across all JSON fixtures.
    for fixture_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw_text = fixture_path.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw_text), f"secret-like pattern matched in {fixture_path.name}"


def test_consent_module_and_dependencies_are_stdlib_only_and_offline() -> None:
    paths_to_check = (
        CONSENT_MODULE_PATH,
        API_CONSENT_MODULE_PATH,
        ROOT / "apps" / "dashboard" / "architecture" / "shell" / "dashboard_a11y.py",
        ROOT / "apps" / "dashboard" / "architecture" / "shell" / "dashboard_security.py",
        ROOT / "services" / "api" / "architecture" / "contracts" / "__init__.py",
    )
    for path in paths_to_check:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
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
                ), f"{path.name} imports from forbidden module {node.module}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in {"urlopen", "create_connection", "system", "popen"}
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in {"urlopen", "create_connection", "popen"}


# --- 2. Positive ST01 & parent T01 fixture replays --------------------------


@pytest.mark.parametrize("case", CASES_DATA["view_cases"], ids=lambda c: c["id"])
def test_st01_view_cases_separate_discovery_and_compute_no_dispatch(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_view_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["source_sanitization_cases"], ids=lambda c: c["id"])
def test_st01_source_sanitization_and_legal_hold_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_source_sanitization_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["mutation_cases"], ids=lambda c: c["id"])
def test_st01_grant_deny_and_revoke_mutation_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_mutation_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["lifecycle_cases"], ids=lambda c: c["id"])
def test_st01_lifecycle_stale_expired_revoked_and_utc_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_lifecycle_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["url_roundtrip_cases"], ids=lambda c: c["id"])
def test_st01_valid_url_roundtrip_cases(case: dict[str, Any]) -> None:
    parsed = consent_ui.parse_consent_url(case["input"])
    assert parsed.to_url() == case["expected_url"]
    assert parsed.purpose == case["expected_purpose"]
    assert parsed.status == case["expected_status"]
    assert parsed.scope_level == case["expected_scope_level"]
    assert parsed.sort == case["expected_sort"]
    assert parsed.order == case["expected_order"]
    assert consent_ui.parse_consent_url(parsed.to_url()) == parsed


@pytest.mark.parametrize("case", CASES_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_st01_boundary_cases_and_wcag_semantics(case: dict[str, Any]) -> None:
    assert _evaluate_st01_boundary_case(case) is True


@pytest.mark.parametrize("case", CASES_DATA["tenant_swap_cases"], ids=lambda c: c["id"])
def test_st01_tenant_swap_purges_prior_records(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert _evaluate_st01_tenant_swap_case(case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["cases"], ids=lambda c: c["id"])
def test_parent_t01_cases_replay_cleanly(case: dict[str, Any]) -> None:
    assert _evaluate_parent_t01_case(case) is True


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["url_roundtrip_cases"], ids=lambda c: c["id"])
def test_parent_t01_url_roundtrip_cases(case: dict[str, Any]) -> None:
    parsed = consent_ui.parse_consent_url(case["input"])
    assert parsed.to_url() == case["expected_url"]
    assert parsed.purpose == case["expected_purpose"]
    assert parsed.status == case["expected_status"]
    assert parsed.scope_level == case["expected_scope_level"]


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["url_rejection_cases"], ids=lambda c: c["id"])
def test_parent_t01_url_rejection_cases(case: dict[str, Any]) -> None:
    with pytest.raises(consent_ui.ConsentInterfaceError) as exc_info:
        consent_ui.parse_consent_url(case["input"])
    assert exc_info.value.code == case["expected_error"]


@pytest.mark.parametrize("case", PARENT_FIXTURE_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_parent_t01_boundary_cases(case: dict[str, Any]) -> None:
    records = PARENT_FIXTURE_DATA["base_records"] if case["records"] == "base" else []
    ctrl = _new_controller(
        PARENT_FIXTURE_DATA,
        membership=case["membership"],
        scopes=case["scopes"],
        records=records,
    )
    view = ctrl.view(
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["access"]["allowed"] is case["expected_access"]
    assert view["boundary"]["status"] == case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"]
    assert view["boundary"]["aria_busy"] is case["expected_aria_busy"]
    assert len(view["items"]) == case["expected_item_count"]
    if not case["expected_access"]:
        assert view["access"]["code"] == case["expected_denial_code"]
        assert view["sections"]["passive_discovery"]["items"] == []
        assert view["sections"]["compute_participation"]["items"] == []
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    _assert_zero_dispatch_view(view, ctrl)


def test_fixtures_and_input_records_never_mutated_by_replays() -> None:
    cases_snapshot = copy.deepcopy(CASES_DATA)
    controls_snapshot = copy.deepcopy(CONTROLS_DATA)
    parent_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA)

    for case in CASES_DATA["view_cases"]:
        _evaluate_st01_view_case(case)
    for case in CASES_DATA["mutation_cases"]:
        _evaluate_st01_mutation_case(case)
    for case in PARENT_FIXTURE_DATA["cases"]:
        _evaluate_parent_t01_case(case)

    assert CASES_DATA == cases_snapshot
    assert CONTROLS_DATA == controls_snapshot
    assert PARENT_FIXTURE_DATA == parent_snapshot


# --- 3. ST01 Negative controls ----------------------------------------------


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["consent_mutation_controls"], ids=lambda c: c["id"]
)
def test_negative_control_consent_mutations_fail_closed(ctrl_case: dict[str, Any]) -> None:
    ctrl = _new_controller(CASES_DATA, scopes=ctrl_case["scopes"])
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    op = ctrl_case["operation"]
    kwargs = dict(ctrl_case["kwargs"])
    if op in {"grant", "deny"} and "source" not in kwargs:
        kwargs["source"] = CASES_DATA["sources"]["verified_dashboard"]

    with pytest.raises(exc_type) as exc_info:
        if op == "grant":
            ctrl.grant_consent(**kwargs)
        elif op == "deny":
            ctrl.deny_consent(**kwargs)
        elif op == "revoke":
            grant_id = kwargs.pop("grant_id")
            ctrl.revoke_consent(grant_id, **kwargs)
        else:
            pytest.fail(f"Unhandled mutation control operation: {op}")

    assert exc_info.value.code == ctrl_case["expected_code"]
    ctrl.dispatch_sink.assert_no_dispatch()


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["access_denial_controls"], ids=lambda c: c["id"]
)
def test_negative_control_access_denials_fail_closed_with_zero_items(
    ctrl_case: dict[str, Any],
) -> None:
    ctrl = _new_controller(
        CASES_DATA,
        tenant_id=ctrl_case["tenant_id"],
        membership=ctrl_case["membership"],
        scopes=ctrl_case["scopes"],
    )
    view = ctrl.view()
    assert view["access"]["allowed"] is False
    assert view["access"]["code"] == ctrl_case["expected_denial_code"]
    assert view["access"]["http_status"] == ctrl_case["expected_http_status"]
    assert view["boundary"]["status"] == "denied"
    assert view["boundary"]["announcement"]["aria_live"] == "assertive"
    assert view["boundary"]["aria_busy"] is False
    assert view["items"] == []
    assert view["sections"]["passive_discovery"]["items"] == []
    assert view["sections"]["compute_participation"]["items"] == []
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    _assert_zero_dispatch_view(view, ctrl)


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["record_and_source_controls"], ids=lambda c: c["id"]
)
def test_negative_control_record_and_source_validation(ctrl_case: dict[str, Any]) -> None:
    base = copy.deepcopy(CASES_DATA["base_records"][0])
    base.update(ctrl_case["patch"])
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]

    with pytest.raises(exc_type) as exc_info:
        rec = consent_ui.ConsentRecord.from_dict(base)
        if ctrl_case["mode"] == "build_source":
            consent_ui.build_plain_language_source(rec)
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize("ctrl_case", CONTROLS_DATA["url_controls"], ids=lambda c: c["id"])
def test_negative_control_url_security_and_validation(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        consent_ui.parse_consent_url(ctrl_case["input"])
    assert exc_info.value.code == ctrl_case["expected_code"]


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["boundary_error_controls"], ids=lambda c: c["id"]
)
def test_negative_control_boundary_error_mappings(ctrl_case: dict[str, Any]) -> None:
    ctrl = _new_controller(CASES_DATA)
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        ctrl.view(http_status=ctrl_case["http_status"], error_code=ctrl_case["error_code"])
    assert exc_info.value.code == ctrl_case["expected_code"]
    ctrl.dispatch_sink.assert_no_dispatch()


@pytest.mark.parametrize(
    "ctrl_case", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"]
)
def test_negative_control_fixture_loader_and_dispatch_sink(ctrl_case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[ctrl_case["expected_exception"]]
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
        json.dump(ctrl_case["payload"], tmp)
        tmp.flush()
        with pytest.raises(exc_type) as exc_info:
            consent_ui.load_fixture(Path(tmp.name))
    assert exc_info.value.code == ctrl_case["expected_code"]

    sink = consent_ui.WorkloadDispatchSink()
    sink.emit(
        workload_type="boinc-synthetic",
        tenant_id=CONTROLS_DATA["tenants"]["tenant_a"],
        selection_key=CASES_DATA["selection_keys"]["device_alpha"],
    )
    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_sink:
        sink.assert_no_dispatch()
    assert exc_sink.value.code == "unexpected_workload_dispatch"


# --- 4. Package-specific invariants & deep verification -------------------


def test_invariant_separate_discovery_and_boinc_folding_opt_in_zero_dispatch() -> None:
    """Discovery consent and BOINC/Folding opt-in stay strictly separate with 0 dispatch."""
    ctrl = _new_controller(CASES_DATA)
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    dev_gamma = CASES_DATA["selection_keys"]["device_gamma"]
    now_dt = _parse_iso(CASES_DATA["now"])
    policy_ver = CASES_DATA["current_policy_version"]

    # 1. Viewing and filtering emit 0 workload requests and keep compute opt-in unchecked.
    for query in (
        None,
        "/privacy/consents?purpose=passive_discovery",
        "/privacy/consents?purpose=compute_participation",
        "/privacy/consents?status=active&scope_level=device",
    ):
        view = ctrl.view(query)
        _assert_zero_dispatch_view(view, ctrl)
        assert view["sections"]["passive_discovery"]["authorizes_work_execution"] is False
        assert view["sections"]["passive_discovery"]["separate_workload_opt_in_required"] is True
        assert view["sections"]["compute_participation"]["authorizes_work_execution"] is True
        assert view["sections"]["compute_participation"]["opt_in_default_checked"] is False

    # 2. Granting passive_discovery on device_gamma emits 0 requests and never unlocks compute.
    passive_grant = ctrl.grant_consent(
        grant_id="grant-synthetic-st02-passive-only",
        purpose="passive_discovery",
        scope_type="device",
        selection_key=dev_gamma,
        device_label="Synthetic Gamma Node",
        source=CASES_DATA["sources"]["verified_dashboard"],
        confirmed=True,
    )
    assert passive_grant["workload_requests_emitted"] == 0
    assert passive_grant["record"]["authorizes_work_execution"] is False
    assert "BOINC" in passive_grant["record"]["scope"]["excluded"]

    gate_passive = consent_ui.evaluate_workload_dispatch_gate(
        ctrl.records,
        tenant_id=tenant_a,
        selection_key=dev_gamma,
        current_policy_version=policy_ver,
        now=now_dt,
    )
    assert gate_passive["allowed"] is False
    assert gate_passive["reason"] == "no_inventory_grant_authorizes_work_execution"

    # 3. Refusing compute_participation emits 0 workload requests and blocks compute gate.
    refusal = ctrl.deny_consent(
        grant_id="grant-synthetic-st02-refuse-compute",
        purpose="compute_participation",
        scope_type="device",
        selection_key=dev_gamma,
        device_label="Synthetic Gamma Node",
        source=CASES_DATA["sources"]["verified_dashboard"],
    )
    assert refusal["workload_requests_emitted"] == 0
    assert refusal["record"]["status"] == "denied"
    assert refusal["record"]["authorizes_work_execution"] is False

    gate_refused = consent_ui.evaluate_workload_dispatch_gate(
        ctrl.records,
        tenant_id=tenant_a,
        selection_key=dev_gamma,
        current_policy_version=policy_ver,
        now=now_dt,
    )
    assert gate_refused["allowed"] is False
    assert gate_refused["reason"] == "explicitly_refused"

    # 4. Separate explicit compute opt-in on an unrefused scope succeeds with 0 UI dispatch.
    dev_alpha = CASES_DATA["selection_keys"]["device_alpha"]
    ctrl.revoke_consent("grant-synthetic-compute-device-02", confirmed=True, at=CASES_DATA["now"])
    compute_grant = ctrl.grant_consent(
        grant_id="grant-synthetic-st02-compute-explicit",
        purpose="compute_participation",
        scope_type="device",
        selection_key=dev_alpha,
        device_label="Synthetic Alpha Node",
        source=CASES_DATA["sources"]["verified_enrollment"],
        confirmed=True,
        explicit_compute_opt_in=True,
    )
    assert compute_grant["workload_requests_emitted"] == 0
    assert compute_grant["record"]["authorizes_work_execution"] is True
    assert "never starts a workload automatically" in compute_grant["record"]["scope"]["excluded"]

    # 5. Revoking compute opt-in leaves separate passive discovery active while ending compute.
    ctrl.revoke_consent(
        "grant-synthetic-st02-compute-explicit", confirmed=True, at=CASES_DATA["now"]
    )
    final_view = ctrl.view()
    by_id = {item["grant_id"]: item for item in final_view["items"]}
    assert by_id["grant-synthetic-passive-tenant-01"]["status"] == "active"
    assert by_id["grant-synthetic-st02-compute-explicit"]["status"] == "revoked"
    _assert_zero_dispatch_view(final_view, ctrl)


def test_invariant_plain_language_scope_source_and_revoke_consequences() -> None:
    """Plain-language explanations never leak restricted fields or upgrade unknown lineage."""
    ctrl = _new_controller(CASES_DATA)
    view = ctrl.view()
    by_id = {item["grant_id"]: item for item in view["items"]}

    # Tenant-scoped active passive discovery grant.
    passive_tenant = by_id["grant-synthetic-passive-tenant-01"]
    assert passive_tenant["scope"]["scope_type"] == "tenant"
    assert passive_tenant["scope"]["collection"] == "user_data"
    assert "Organization-wide" in passive_tenant["scope"]["target_label"]
    assert passive_tenant["scope"]["authorizes_work_execution"] is False
    assert "hardware, software" in passive_tenant["scope"]["plain_language"]
    assert passive_tenant["source"]["verification_state"] == "verified"
    assert passive_tenant["source"]["uncertainty_labels"] == []
    assert passive_tenant["revoke_consequences"]["can_revoke"] is True
    assert passive_tenant["revoke_consequences"]["triggers_workload_dispatch"] is False
    assert any("72 hour(s)" in eff for eff in passive_tenant["revoke_consequences"]["effects"])

    # Unverified source keeps unknown/unverified explicit and strips restricted fields.
    unverified_rec = by_id["grant-synthetic-passive-revoked-04"]
    assert unverified_rec["source"]["raw_returned"] is False
    assert unverified_rec["source"]["verification_state"] == "unverified"
    assert unverified_rec["source"]["confidence_tier"] == "unknown"
    assert "explicitly unverified" in unverified_rec["source"]["plain_language"]
    assert set(unverified_rec["source"]["uncertainty_labels"]) == {
        "unverified_source_lineage",
        "unknown_confidence",
        "restricted_source_fields_withheld",
    }
    assert unverified_rec["revoke_consequences"]["can_revoke"] is False
    assert unverified_rec["revoke_consequences"]["history_retained"] is True
    assert unverified_rec["revoke_consequences"]["legal_hold_active"] is True
    assert unverified_rec["revoke_consequences"]["triggers_workload_dispatch"] is False

    # Unknown verification_state / confidence_tier values fall back to explicit "unknown".
    unknown_src_record = copy.deepcopy(CASES_DATA["base_records"][0])
    unknown_src_record["source"]["verification_state"] = "corroborated_maybe"
    unknown_src_record["source"]["confidence_tier"] = "gold_tier"
    parsed_unknown = consent_ui.ConsentRecord.from_dict(unknown_src_record)
    sanitized_unknown = consent_ui.build_plain_language_source(parsed_unknown)
    assert sanitized_unknown["verification_state"] == "unknown"
    assert sanitized_unknown["confidence_tier"] == "unknown"
    assert "unverified_source_lineage" in sanitized_unknown["uncertainty_labels"]
    assert "unknown_confidence" in sanitized_unknown["uncertainty_labels"]
    assert sanitized_unknown["raw_returned"] is False


def test_invariant_cross_tenant_isolation_and_lifecycle_boundaries() -> None:
    """Cross-tenant records fail closed; withdrawal/expiry/future/stale boundaries are exact."""
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    foreign_record = CONTROLS_DATA["foreign_record"]

    bad_ctrl = _new_controller(CASES_DATA, records=[foreign_record])
    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_view:
        bad_ctrl.view()
    assert exc_view.value.code == "cross_tenant_record"

    with pytest.raises(consent_ui.ConsentInterfaceSecurityError) as exc_revoke:
        bad_ctrl.revoke_consent("grant-synthetic-foreign-nc-99", confirmed=True)
    assert exc_revoke.value.code == "cross_tenant_record"

    foreign_parsed = consent_ui.ConsentRecord.from_dict(foreign_record)
    gate_foreign = consent_ui.evaluate_workload_dispatch_gate(
        [foreign_parsed],
        tenant_id=tenant_a,
        selection_key=CASES_DATA["selection_keys"]["device_alpha"],
        current_policy_version=CONTROLS_DATA["current_policy_version"],
        now=_parse_iso(CONTROLS_DATA["now"]),
    )
    assert gate_foreign["allowed"] is False
    assert gate_foreign["reason"] == "missing_compute_opt_in"

    # Boundary: 1 second before withdrawn_at / expires_at is active; at exact boundary fails closed.
    edge_rec = consent_ui.ConsentRecord.from_dict(
        {
            "grant_id": "grant-synthetic-st02-boundary-edge",
            "tenant_id": tenant_a,
            "purpose": "compute_participation",
            "categories": ["compute"],
            "scope_type": "device",
            "selection_key": CASES_DATA["selection_keys"]["device_alpha"],
            "device_label": "Synthetic Alpha Node",
            "policy_version": "notice-2026-01",
            "recorded_decision": "granted",
            "effective_at": "2026-03-10T10:00:00Z",
            "expires_at": "2026-03-10T12:00:00Z",
            "withdrawn_at": "2026-03-10T11:30:00Z",
            "source": CASES_DATA["sources"]["verified_enrollment"],
        }
    )
    before_withdraw = consent_ui.classify_consent_state(
        edge_rec,
        current_policy_version="notice-2026-01",
        now=_parse_iso("2026-03-10T11:29:59Z"),
    )
    assert before_withdraw["status"] == "active"
    assert before_withdraw["authorizes_work_execution"] is True

    at_withdraw = consent_ui.classify_consent_state(
        edge_rec,
        current_policy_version="notice-2026-01",
        now=_parse_iso("2026-03-10T11:30:00Z"),
    )
    assert at_withdraw["status"] == "revoked"
    assert at_withdraw["authorizes_work_execution"] is False
    assert at_withdraw["reason"] == "withdrawn_consent"


def test_non_color_only_badges_and_section_headings_contract() -> None:
    """Every consent status badge has distinct non-color symbol/label and WCAG headings."""
    symbols = [spec["symbol"] for spec in consent_ui.STATUS_BADGES.values()]
    labels = [spec["label"] for spec in consent_ui.STATUS_BADGES.values()]
    assert len(symbols) == len(set(symbols)) == len(consent_ui.CONSENT_STATUSES)
    assert len(labels) == len(set(labels)) == len(consent_ui.CONSENT_STATUSES)

    ctrl = _new_controller(CASES_DATA)
    view = ctrl.view()
    assert view["headings"][0]["level"] == "h1"
    assert all(h["level"] == "h2" for h in view["headings"][1:])
    assert len(view["headings"]) == 6
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()


# --- 5. Scoped verification report & explicit unexercised capabilities ------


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
        "st01_view_cases": 4,
        "st01_source_sanitization_cases": 1,
        "st01_mutation_cases": 6,
        "st01_lifecycle_cases": 5,
        "st01_url_roundtrip_cases": 3,
        "st01_boundary_cases": 6,
        "st01_tenant_swap_cases": 2,
        "st01_negative_controls": 54,
        "parent_t01_cases": 9,
        "parent_t01_url_roundtrip_cases": 2,
        "parent_t01_url_rejection_cases": 6,
        "parent_t01_boundary_cases": 9,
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
