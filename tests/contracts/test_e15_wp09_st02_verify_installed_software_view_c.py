"""Offline stdlib-only contract verification suite for UAD-E15-WP09-T01-ST02 (#1126).

Verifies the E15-09 Device-Scoped Observed Installations List contract
(``docs/architecture/contracts/e15-09-installations-list.md``) and parent T01
implementation (``apps/dashboard/installations/list/``, #1094) against both the
sibling ST01 synthetic fixtures (``tests/fixtures/uad/e15/installations/list/``,
#1125) and the parent T01 fixture (``apps/dashboard/installations/list/fixtures.json``).

Package-specific invariant verified:
    Mark partial visibility and source conflicts; removed state appears only
    with explicit evidence.

Testing requirements verified:
    Synthetic package upgrade, limited work profile and observation permission
    loss.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or subprocess I/O, synthetic data only. Records deterministic
verification output, explicit ``unknown`` / ``not_run`` / ``not_supported``
dispositions, ``passive_discovery_only: true``,
``operational_approval_granted: false``, and unexercised capabilities without
mutating existing code, fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timezone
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.home.overview import overview_coverage as coverage  # noqa: E402
from apps.dashboard.installations.list import (  # noqa: E402
    e15_wp09_render_device_scoped_observed_installations_and_access as access,
    e15_wp09_render_device_scoped_observed_installations_and_model as model,
)

WORK_ITEM_ID = "UAD-E15-WP09-T01-ST02"
ISSUE_NUMBER = 1126
PARENT_WORK_ITEM_ID = "UAD-E15-WP09-T01"
PARENT_ISSUE_NUMBER = 1094
SIBLING_WORK_ITEM_ID = "UAD-E15-WP09-T01-ST01"
SIBLING_ISSUE_NUMBER = 1125
WP_ID = "UAD-E15-WP09"
WP_ISSUE_NUMBER = 1078

PACKAGE_INVARIANT = (
    "Mark partial visibility and source conflicts; removed state appears only "
    "with explicit evidence."
)

DISPOSITION_STATES: tuple[str, ...] = (
    "observed_pass",
    "not_run",
    "not_supported",
    "unknown",
)

T01_DIR = ROOT / "apps" / "dashboard" / "installations" / "list"
T01_ACCESS_PATH = (
    T01_DIR / "e15_wp09_render_device_scoped_observed_installations_and_access.py"
)
T01_MODEL_PATH = (
    T01_DIR / "e15_wp09_render_device_scoped_observed_installations_and_model.py"
)
PARENT_FIXTURE_PATH = T01_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    T01_DIR / "test_e15_wp09_render_device_scoped_observed_installations_and.py"
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "installations" / "list"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp09_st01_installed_software_view.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-09-installations-list.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP09-T01-ST02.md"

CASES_DATA: dict[str, Any] = model.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)

CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "InstallationsListSecurityError": access.InstallationsListSecurityError,
    "InstallationsListContractError": access.InstallationsListContractError,
    "InstallationsListModelError": model.InstallationsListModelError,
}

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

FORBIDDEN_PASSIVE_KEYS: frozenset[str] = frozenset(
    {
        "mdm_command",
        "command",
        "execute",
        "install",
        "remove",
        "lock",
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
        "capability_id": "UNEXERCISED-BROWSER-DOM-CSS-CONTRAST",
        "area": "live_browser_dom_and_css_contrast",
        "status": "not_run",
        "detail": (
            "Offline stdlib verification inspects WCAG 2.2 AA heading levels, "
            "landmarks, live regions, target sizes, and non-color-only markers; "
            "live browser DOM rendering and computed CSS contrast are not run."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-09-installations-list.md",
        "contract_keyword": "No browser, DOM, or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-E13-11-API-TRANSPORT",
        "area": "live_api_and_session_transport",
        "status": "not_run",
        "detail": (
            "No live HTTP server or E13-11 endpoint is queried over a network "
            "socket; the view model consumes recorded synthetic E13-11 payloads."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-09-installations-list.md",
        "contract_keyword": "No live API calls",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog schema "
            "isolation and persistence are not executed offline; unit isolation "
            "and catalog lineage are verified at the view-model boundary."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-VERIFICATION",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Platform support matrix entries in project/platform-matrix.yaml "
            "remain explicitly not-yet-verified across real endpoints and OS profiles."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "nested_contract_directory_layout",
        "status": "not_run",
        "detail": (
            "Deliverable layout tests/contracts/uad/e15/installations/list/ is "
            "delivered via globally unique basename "
            "tests/contracts/test_e15_wp09_st02_verify_installed_software_view_c.py "
            "without adding tests/contracts/__init__.py."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-09-installations-list.md",
        "contract_keyword": "tests/contracts/uad/e15/installations/list/",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN",
        "area": "compute_participation_separate_opt_in",
        "status": "not_supported",
        "detail": (
            "E15-09 is strictly passive and read-only (passive_discovery_only: true, "
            "operational_approval_granted: false); imperative actions and compute "
            "participation require a separately authorized action path per ADR 0002."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every verification check runs 100% offline with zero subprocess I/O."""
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
            side_effect=AssertionError("offline contract suite: subprocess forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess forbidden"),
        ),
    ):
        yield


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


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [caveat["code"] for caveat in document["content"]["caveats"]]


def _build_st01_case(case: dict[str, Any], *, path: str | None = None) -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), case["patch"])
    query = case.get("query", "")
    route_path = path or f"/devices/{CASES_DATA['selection_key']}/installations{query}"
    raw_scopes = case.get("scopes", ("tenant:read",))
    scopes = set(raw_scopes) if raw_scopes is not None else None
    return model.build_installations_list(
        payload,
        path=route_path,
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        scopes=scopes,
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )


def _build_parent_case(case: dict[str, Any], *, path: str | None = None) -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(PARENT_FIXTURE_DATA["base"]), case["patch"])
    route_path = path or f"/devices/{PARENT_FIXTURE_DATA['selection_key']}/installations"
    return model.build_installations_list(
        payload,
        path=route_path,
        current_tenant_id=PARENT_FIXTURE_DATA["tenants"]["tenant_a"],
        now=PARENT_FIXTURE_DATA["now"],
    )


def _assert_document_invariants(
    document: dict[str, Any],
    *,
    label: str,
    private_ids: tuple[str, ...],
) -> None:
    assert document["route"]["url_safe"] is True, label
    assert document["page"]["plane"] == "private_user_device", label
    assert document["capabilities"] == {"read_only": True, "actions": []}, label
    assert document["access"]["aria"]["aria_atomic"] is True, label
    assert not (_collect_keys(document) & FORBIDDEN_PASSIVE_KEYS), label
    assert shell_security.find_private_keys(document["route"]) == [], label
    assert shell_security.find_private_keys(document["content"]) == [], label

    serialized = json.dumps(document)
    for private_id in private_ids:
        assert private_id not in serialized, (label, private_id)

    content = document["content"]
    assert content["pagination"]["cursor_in_url"] is False, label
    if document["access"]["status"] == "denied":
        assert content["state"] == "denied", label
        assert content["device"] is None, label
        assert content["visibility"] is None, label
        assert content["profiles"] == [], label
        assert content["installations"] == [], label
        assert content["summary"] is None, label
        assert document["access"]["aria"]["role"] == "alert", label
        assert document["access"]["aria"]["aria_live"] == "assertive", label
        assert len(document["headings"]) == 1, label
        assert document["headings"][0]["level"] == 1, label
        return

    assert content["visibility"]["implied_full_inventory"] is False, label
    assert document["wcag"]["list_semantics"] is True, label
    assert document["wcag"]["status_text_not_color_only"] is True, label
    assert document["wcag"]["target_size_px"] == 44, label
    assert document["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}, label
    assert {h["id"] for h in document["headings"]} == {
        "installations-list-heading",
        "visibility-heading",
        "profiles-heading",
        "installations-heading",
        "caveats-heading",
    }, label
    if content["summary"] is not None:
        assert content["summary"]["implied_full_inventory"] is False, label


def _assert_expected_case_outcomes(
    document: dict[str, Any],
    expected: dict[str, Any],
    *,
    label: str,
) -> None:
    assert document["access"]["status"] == expected["access"], label
    if "access_code" in expected:
        assert document["access"]["code"] == expected["access_code"], label
    content = document["content"]
    assert content["state"] == expected["content_state"], label

    codes = _caveat_codes(document)
    for code in expected.get("caveats", []):
        assert code in codes, (label, code, codes)

    if expected["access"] == "denied":
        return

    if "visibility_status" in expected:
        assert content["visibility"]["status"] == expected["visibility_status"], label
    if "partial_visibility" in expected:
        assert content["visibility"]["partial_visibility"] is expected["partial_visibility"], label
    if "permission_lost" in expected:
        assert content["visibility"]["permission_lost"] is expected["permission_lost"], label
    if "has_conflicts" in expected:
        assert content["visibility"]["has_conflicts"] is expected["has_conflicts"], label
    if "aria_busy" in expected:
        assert document["access"]["aria"]["aria_busy"] is expected["aria_busy"], label
    if "filtered_out_count" in expected:
        assert content["filtered_out_count"] == expected["filtered_out_count"], label
    if "returned_count" in expected:
        assert len(content["installations"]) == expected["returned_count"], label
    if "total_matching" in expected:
        assert content["pagination"]["total_matching"] == expected["total_matching"], label
    if "cursor_in_url" in expected:
        assert content["pagination"]["cursor_in_url"] is expected["cursor_in_url"], label

    summary = content["summary"]
    for metric in ("total", "observed", "removed", "unknown", "upgraded"):
        if metric in expected:
            assert summary is not None, label
            assert summary[metric] == expected[metric], (label, metric)

    if "first_item" in expected:
        item = content["installations"][0]
        first = expected["first_item"]
        for key in (
            "state",
            "profile_kind",
            "partial_visibility",
            "has_source_conflict",
            "conflict_kind",
        ):
            if key in first:
                assert item[key] == first[key], (label, key)
        if "removal_implied" in first:
            assert item["uncertainty"]["removal_implied"] is first["removal_implied"], label
        if "uncertainty_level" in first:
            assert item["uncertainty"]["level"] == first["uncertainty_level"], label
        for reason in first.get("uncertainty_reasons", []):
            assert reason in item["uncertainty"]["reasons"], (label, reason)
        if "upgraded" in first:
            assert item["version"]["upgraded"] is first["upgraded"], label
        if "current_version" in first:
            assert item["version"]["current"] == first["current_version"], label
        if "previous_versions" in first:
            assert item["version"]["previous"] == first["previous_versions"], label
        if "version_conflict" in first:
            assert item["version"]["conflict"] is first["version_conflict"], label
        if "version_state" in first:
            assert item["version"]["version_state"] == first["version_state"], label
        if "first_observed_at" in first:
            assert item["dates"]["first_observed_at"] == first["first_observed_at"], label
        if "last_observed_at" in first:
            assert item["dates"]["last_observed_at"] == first["last_observed_at"], label
        if "removed_at" in first:
            assert item["dates"]["removed_at"] == first["removed_at"], label
        if "catalog_status" in first:
            assert item["software"]["catalog_status"] == first["catalog_status"], label
        if "catalog_id" in first:
            assert item["software"]["catalog_id"] == first["catalog_id"], label
        if "match_confidence" in first:
            assert item["software"]["match_confidence"] == first["match_confidence"], label


def _evaluate_control(control: dict[str, Any]) -> bool:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            access.parse_installations_path(control["path"])
        assert exc_info.value.code == control["expected_code"]
        return True

    if category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            access.parse_installations_path(control["path"])
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, access.InstallationsListSecurityError)
        return True

    if category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        operation = control["operation"]
        if operation == "replace_payload":
            payload = copy.deepcopy(control["payload"])
        elif operation == "patch":
            payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), control["patch"])
        else:
            raise AssertionError(f"Unsupported payload_validation operation: {operation!r}")

        before = copy.deepcopy(payload)
        tenant_id = control.get("current_tenant_id", CASES_DATA["tenants"]["tenant_a"])
        with pytest.raises(expected_exc) as exc_info:
            model.build_installations_list(
                payload,
                path=f"/devices/{CASES_DATA['selection_key']}/installations",
                current_tenant_id=tenant_id,
                now=CASES_DATA["now"],
                stale_after_seconds=CASES_DATA["stale_after_seconds"],
            )
        assert payload == before
        if "expected_code" in control:
            assert getattr(exc_info.value, "code", None) == control["expected_code"]
        return True

    if category == "fixture_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with tempfile.TemporaryDirectory() as directory:
            fixture_file = Path(directory) / "fixture.json"
            if "raw_text" in control:
                fixture_file.write_text(control["raw_text"], encoding="utf-8")
            else:
                fixture_file.write_text(
                    json.dumps(control["fixture_payload"]),
                    encoding="utf-8",
                )
            with pytest.raises(expected_exc):
                model.load_fixture(fixture_file)
        return True

    if category == "removal_evidence_negative_control":
        for case_id in control["non_removal_case_ids"]:
            document = _build_st01_case(CASES_BY_ID[case_id])
            content = document["content"]
            assert content["summary"]["removed"] == 0, case_id
            for item in content["installations"]:
                assert item["state"] != "removed", (case_id, item["software"]["name"])
                assert item["uncertainty"]["removal_implied"] is False, case_id
                assert item["dates"]["removed_at"] is None, case_id
        return True

    if category == "denial_privacy_invariant":
        for case_id in control["denied_case_ids"]:
            document = _build_st01_case(CASES_BY_ID[case_id])
            assert document["access"]["status"] == "denied"
            assert document["content"]["state"] == "denied"
            assert document["content"]["device"] is None
            assert document["content"]["visibility"] is None
            assert document["content"]["profiles"] == []
            assert document["content"]["installations"] == []
            assert document["content"]["summary"] is None
            assert document["access"]["aria"]["role"] == "alert"
            assert document["access"]["aria"]["aria_live"] == "assertive"
            serialized = json.dumps(document)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)
        return True

    if category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in CASES:
            document = _build_st01_case(case)
            assert document["capabilities"] == {"read_only": True, "actions": []}
            assert not (_collect_keys(document) & forbidden), case["id"]
        return True

    raise AssertionError(f"Unexpected negative control category: {category!r}")


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside offline ST01/T01 execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_contract_verification_report() -> dict[str, Any]:
    """Assemble deterministic offline verification report for UAD-E15-WP09-T01-ST02."""
    st01_case_results = []
    private_ids = (
        CASES_DATA["tenants"]["tenant_a"],
        CASES_DATA["tenants"]["tenant_b"],
        CASES_DATA["devices"]["device_1"],
        CASES_DATA["devices"]["device_2"],
    )
    for case in CASES:
        document = _build_st01_case(case)
        _assert_document_invariants(document, label=case["id"], private_ids=private_ids)
        _assert_expected_case_outcomes(document, case["expected"], label=case["id"])
        st01_case_results.append({"id": case["id"], "passed": True})

    parent_private_ids = (
        PARENT_FIXTURE_DATA["tenants"]["tenant_a"],
        PARENT_FIXTURE_DATA["tenants"]["tenant_b"],
        PARENT_FIXTURE_DATA["devices"]["device_1"],
        PARENT_FIXTURE_DATA["devices"]["device_2"],
    )
    parent_case_results = []
    for case in PARENT_CASES:
        document = _build_parent_case(case)
        _assert_document_invariants(
            document, label=f"parent:{case['id']}", private_ids=parent_private_ids
        )
        _assert_expected_case_outcomes(
            document, case["expected"], label=f"parent:{case['id']}"
        )
        parent_case_results.append({"id": case["id"], "passed": True})

    control_results = [
        {"id": control["id"], "passed": _evaluate_control(control)}
        for control in CONTROLS
    ]

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "contract": "e15-09-installations-list",
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp09_st02_verify_installed_software_view_c.py "
            "tests/contracts/test_e15_wp09_st01_installed_software_view.py "
            "apps/dashboard/installations/list/"
            "test_e15_wp09_render_device_scoped_observed_installations_and.py"
        ),
        "expected_exit_code": 0,
        "all_passed": (
            all(r["passed"] for r in st01_case_results)
            and all(r["passed"] for r in parent_case_results)
            and all(r["passed"] for r in control_results)
        ),
        "invariant": PACKAGE_INVARIANT,
        "disposition_states": DISPOSITION_STATES,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "exercised": {
            "st01_positive_cases": len(st01_case_results),
            "parent_t01_cases": len(parent_case_results),
            "st01_negative_controls": len(control_results),
            "route_security_controls": sum(
                1 for c in CONTROLS if c["category"] == "route_security"
            ),
            "route_contract_controls": sum(
                1 for c in CONTROLS if c["category"] == "route_contract"
            ),
            "payload_validation_controls": sum(
                1 for c in CONTROLS if c["category"] == "payload_validation"
            ),
            "fixture_validation_controls": sum(
                1 for c in CONTROLS if c["category"] == "fixture_validation"
            ),
            "removal_evidence_negative_controls": sum(
                1
                for c in CONTROLS
                if c["category"] == "removal_evidence_negative_control"
            ),
            "denial_privacy_controls": sum(
                1 for c in CONTROLS if c["category"] == "denial_privacy_invariant"
            ),
            "passive_only_controls": sum(
                1 for c in CONTROLS if c["category"] == "passive_only_invariant"
            ),
        },
        "assertions_summary": {
            "partial_visibility_marked": True,
            "source_conflicts_preserved_without_coercion": True,
            "removed_requires_explicit_evidence": True,
            "synthetic_package_upgrade_preserves_history": True,
            "limited_work_profile_isolated_lower_bound": True,
            "observation_permission_loss_never_empty_or_removed": True,
            "three_collections_user_data_isolation_enforced": True,
            "fail_closed_denials_zero_leaks": True,
            "url_safe_routing_and_in_memory_cursor": True,
            "passive_only_wcag_2_2_aa_enforced": True,
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Sibling artifacts, contract alignment, and stdlib purity ------------


def test_sibling_artifacts_layout_and_contract_doc_sync() -> None:
    for required_dir in (T01_DIR, FIXTURE_DIR):
        assert required_dir.is_dir(), required_dir
    for required_file in (
        T01_ACCESS_PATH,
        T01_MODEL_PATH,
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
        ST02_PROMPT_PATH,
    ):
        assert required_file.is_file(), f"missing artifact: {required_file}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        FIXTURE_DIR,
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), no_init_dir
    assert not (ROOT / "db").exists()

    readme_text = ST01_README_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP09-T01-ST01" in readme_text
    assert "#1125" in readme_text
    assert "synthetic" in readme_text.lower()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["contract"] == "uad.e15.installations.list"
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False

    assert PARENT_FIXTURE_DATA["synthetic"] is True
    assert {c["id"] for c in PARENT_CASES} <= set(CASES_BY_ID)
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(control.get("synthetic") is True for control in CONTROLS)
    assert len({control["id"] for control in CONTROLS}) == len(CONTROLS)

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _markdown_block(doc_text, "STATE TABLE") == model.render_state_table()
    assert _markdown_block(doc_text, "CASE TABLE") == model.render_case_table(
        PARENT_FIXTURE_DATA
    )
    for ref in ("#1078", "#1094", "#1125", "#1126", "ADR 0002"):
        assert ref in doc_text, ref
    for code in (
        access.DENIAL_REVOKED,
        access.DENIAL_EXPIRED,
        access.DENIAL_MISSING,
        access.DENIAL_TENANT,
        access.DENIAL_SELECTION,
        model.UNCERTAINTY_LIMITED_WORK_PROFILE,
        model.UNCERTAINTY_PERMISSION_LOST,
        "presence_conflict",
        "version_conflict",
        "source_conflict:presence",
        "source_conflict:version",
    ):
        assert code in doc_text, code

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections

    for path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(raw), f"secret-like pattern matched in {path.name}"


def test_t01_modules_are_stdlib_only_offline_and_free_of_network_or_db_calls() -> None:
    for path in (T01_ACCESS_PATH, T01_MODEL_PATH):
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
                    assert node.func.attr not in {
                        "urlopen",
                        "create_connection",
                        "popen",
                    }


# --- 2. Positive golden cases (ST01 + parent T01) ---------------------------


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_st01_golden_cases_pass_contract_and_invariants(case: dict[str, Any]) -> None:
    base_snapshot = copy.deepcopy(CASES_DATA["base"])
    document = _build_st01_case(case)
    assert CASES_DATA["base"] == base_snapshot

    _assert_document_invariants(
        document,
        label=case["id"],
        private_ids=(
            CASES_DATA["tenants"]["tenant_a"],
            CASES_DATA["tenants"]["tenant_b"],
            CASES_DATA["devices"]["device_1"],
            CASES_DATA["devices"]["device_2"],
        ),
    )
    _assert_expected_case_outcomes(document, case["expected"], label=case["id"])


@pytest.mark.parametrize("case", PARENT_CASES, ids=[case["id"] for case in PARENT_CASES])
def test_parent_t01_golden_cases_pass_contract_and_invariants(
    case: dict[str, Any],
) -> None:
    base_snapshot = copy.deepcopy(PARENT_FIXTURE_DATA["base"])
    document = _build_parent_case(case)
    assert PARENT_FIXTURE_DATA["base"] == base_snapshot

    _assert_document_invariants(
        document,
        label=f"parent:{case['id']}",
        private_ids=(
            PARENT_FIXTURE_DATA["tenants"]["tenant_a"],
            PARENT_FIXTURE_DATA["tenants"]["tenant_b"],
            PARENT_FIXTURE_DATA["devices"]["device_1"],
            PARENT_FIXTURE_DATA["devices"]["device_2"],
        ),
    )
    _assert_expected_case_outcomes(
        document, case["expected"], label=f"parent:{case['id']}"
    )


# --- 3. Package-specific invariants & testing requirements ------------------


def test_invariant_synthetic_package_upgrade_reinstall_and_multi_source() -> None:
    # Sequential upgrade 1.0.0 -> 2.0.0 -> 2.1.0
    upgrade_doc = _build_st01_case(CASES_BY_ID["package-upgrade"])
    u_item = upgrade_doc["content"]["installations"][0]
    assert u_item["state"] == "observed"
    assert u_item["version"]["current"] == "2.1.0"
    assert u_item["version"]["previous"] == ["1.0.0", "2.0.0"]
    assert u_item["version"]["upgraded"] is True
    assert u_item["version"]["conflict"] is False
    assert u_item["dates"]["removed_at"] is None
    assert u_item["uncertainty"]["removal_implied"] is False
    assert u_item["uncertainty"]["level"] == "low"
    assert len(u_item["evidence"]) == 3

    # Reinstall after explicit uninstall resolves to observed, not removed
    reinstall_doc = _build_st01_case(
        CASES_BY_ID["package-upgrade-reinstall-after-uninstall"]
    )
    r_item = reinstall_doc["content"]["installations"][0]
    assert r_item["state"] == "observed"
    assert r_item["version"]["current"] == "2.0.0"
    assert r_item["version"]["previous"] == ["1.0.0"]
    assert r_item["version"]["upgraded"] is True
    assert r_item["dates"]["removed_at"] is None
    assert r_item["uncertainty"]["removal_implied"] is False

    # Multi-source consistent upgrade reports both sources without conflict
    multi_doc = _build_st01_case(CASES_BY_ID["package-upgrade-multi-source-consistent"])
    m_item = multi_doc["content"]["installations"][0]
    assert m_item["state"] == "observed"
    assert m_item["has_source_conflict"] is False
    assert m_item["version"]["conflict"] is False
    assert m_item["version"]["current"] == "2.2.0"
    assert {r["source"]: r["version"] for r in m_item["version"]["reported"]} == {
        "osquery": "2.2.0",
        "fleet": "2.2.0",
    }


def test_invariant_limited_work_profile_visibility_and_profile_isolation() -> None:
    doc = _build_st01_case(CASES_BY_ID["limited-work-profile-three-profiles-isolated"])
    content = doc["content"]
    assert content["state"] == "partial"
    assert content["visibility"]["status"] == "partial"
    assert content["visibility"]["partial_visibility"] is True
    assert content["visibility"]["implied_full_inventory"] is False
    assert "limited_work_profile" in _caveat_codes(doc)

    profiles = {p["profile_kind"]: p for p in content["profiles"]}
    assert set(profiles) == {"user", "work", "system"}
    assert profiles["work"]["visibility"] == "partial"
    assert profiles["work"]["visibility_limit"] == "limited_work_profile"
    assert profiles["work"]["count_is_lower_bound"] is True
    assert profiles["user"]["visibility"] == "complete"
    assert profiles["user"]["count_is_lower_bound"] is False
    assert profiles["system"]["visibility"] == "complete"
    assert profiles["system"]["count_is_lower_bound"] is False

    items = {i["profile_kind"]: i for i in content["installations"]}
    assert items["user"]["state"] == "observed"
    assert items["system"]["state"] == "observed"
    assert items["work"]["state"] == "unknown"
    assert items["work"]["partial_visibility"] is True
    assert items["work"]["uncertainty"]["removal_implied"] is False
    assert items["work"]["dates"]["removed_at"] is None
    assert "limited_work_profile" in items["work"]["uncertainty"]["reasons"]
    assert items["user"]["profile_key"] != items["work"]["profile_key"]
    assert items["user"]["installation_key"] != items["work"]["installation_key"]
    assert items["user"]["profile_key"].startswith("prof_")
    assert items["user"]["installation_key"].startswith("inst_")


def test_invariant_observation_permission_loss_never_empty_or_removed() -> None:
    # Prior-observed + partial absent after permission loss -> unknown, assertive alert
    prior_absent = _build_st01_case(CASES_BY_ID["observation-permission-loss"])
    assert prior_absent["content"]["state"] == "partial"
    assert prior_absent["content"]["visibility"]["permission_lost"] is True
    assert prior_absent["content"]["visibility"]["partial_visibility"] is True
    assert prior_absent["access"]["aria"]["role"] == "alert"
    assert prior_absent["access"]["aria"]["aria_live"] == "assertive"
    pa_item = prior_absent["content"]["installations"][0]
    assert pa_item["state"] == "unknown"
    assert pa_item["partial_visibility"] is True
    assert pa_item["uncertainty"]["level"] == "high"
    assert pa_item["uncertainty"]["removal_implied"] is False
    assert pa_item["dates"]["removed_at"] is None

    # Zero sightings under permission loss -> denied (never empty), implied_full_inventory=False
    zero_doc = _build_st01_case(CASES_BY_ID["permission-loss-zero-sightings"])
    assert zero_doc["content"]["state"] == "denied"
    assert zero_doc["content"]["visibility"]["status"] == "denied"
    assert zero_doc["content"]["visibility"]["permission_lost"] is True
    assert zero_doc["content"]["visibility"]["implied_full_inventory"] is False
    assert zero_doc["access"]["aria"]["role"] == "alert"
    assert zero_doc["access"]["aria"]["aria_live"] == "assertive"

    # Denied profile visibility refuses removal even on complete-looking absent snapshot
    denied_prof = _build_st01_case(CASES_BY_ID["denied-profile-visibility-not-removed"])
    dp_item = denied_prof["content"]["installations"][0]
    assert dp_item["state"] == "unknown"
    assert dp_item["uncertainty"]["removal_implied"] is False
    assert dp_item["dates"]["removed_at"] is None
    assert "permission_denied" in dp_item["uncertainty"]["reasons"]

    # Prior-observed package whose source subsequently lost permission stays marked partial
    prior_obs = _build_st01_case(
        CASES_BY_ID["permission-loss-prior-observed-still-marked-partial"]
    )
    po_item = prior_obs["content"]["installations"][0]
    assert po_item["state"] == "observed"
    assert po_item["partial_visibility"] is True
    assert po_item["uncertainty"]["level"] == "high"
    assert "observation_permission_lost" in po_item["uncertainty"]["reasons"]


def test_invariant_source_conflicts_preserved_without_coercion() -> None:
    presence_doc = _build_st01_case(CASES_BY_ID["source-presence-conflict"])
    p_item = presence_doc["content"]["installations"][0]
    assert presence_doc["content"]["state"] == "partial"
    assert presence_doc["content"]["visibility"]["has_conflicts"] is True
    assert p_item["state"] == "unknown"
    assert p_item["has_source_conflict"] is True
    assert p_item["conflict_kind"] == "presence_conflict"
    assert p_item["uncertainty"]["removal_implied"] is False
    assert p_item["dates"]["removed_at"] is None
    assert "conflicting_evidence" in p_item["uncertainty"]["reasons"]
    assert {s["source"]: s["present"] for s in p_item["sources"]} == {
        "osquery": True,
        "fleet": False,
    }
    assert len(p_item["evidence"]) == 2

    version_doc = _build_st01_case(CASES_BY_ID["source-version-conflict"])
    v_item = version_doc["content"]["installations"][0]
    assert version_doc["content"]["state"] == "partial"
    assert version_doc["content"]["visibility"]["has_conflicts"] is True
    assert v_item["state"] == "observed"
    assert v_item["has_source_conflict"] is True
    assert v_item["conflict_kind"] == "version_conflict"
    assert v_item["version"]["conflict"] is True
    assert v_item["version"]["current"] is None
    assert v_item["version"]["version_state"] == "conflicting"
    assert {r["source"]: r["version"] for r in v_item["version"]["reported"]} == {
        "osquery": "120.1",
        "fleet": "119.8",
    }


@pytest.mark.parametrize(
    "profile_vis,source_status,perm_state,coverage_kind,expected_state,expected_removed",
    [
        ("complete", "ok", "granted", "complete", "removed", True),
        ("partial", "ok", "granted", "complete", "unknown", False),
        ("denied", "ok", "granted", "complete", "unknown", False),
        ("unknown", "ok", "granted", "complete", "unknown", False),
        ("complete", "partial", "granted", "complete", "unknown", False),
        ("complete", "denied", "granted", "complete", "unknown", False),
        ("complete", "error", "granted", "complete", "unknown", False),
        ("complete", "ok", "limited", "complete", "unknown", False),
        ("complete", "ok", "revoked", "complete", "unknown", False),
        ("complete", "ok", "denied", "complete", "unknown", False),
        ("complete", "ok", "unknown", "complete", "unknown", False),
        ("complete", "ok", "granted", "partial", "unknown", False),
    ],
)
def test_invariant_removed_state_gate_matrix(
    profile_vis: str,
    source_status: str,
    perm_state: str,
    coverage_kind: str,
    expected_state: str,
    expected_removed: bool,
) -> None:
    """Removed from absent snapshot is permitted ONLY when profile=complete,
    coverage=complete, source status=ok, and permission_state=granted."""
    payload = copy.deepcopy(CASES_DATA["base"])
    payload["sources"]["fleet"] = {
        "status": source_status,
        "refreshed_at": "2026-01-01T00:00:00Z",
        "expected": True,
        "permission_state": perm_state,
    }
    payload["profiles"] = [
        {
            "profile_kind": "user",
            "profile_id": "501",
            "label": "Personal profile",
            "visibility": profile_vis,
            **(
                {"visibility_limit": "synthetic_limit"}
                if profile_vis != "complete"
                else {}
            ),
        }
    ]
    payload["installations"] = [
        {
            "installation_id": "10000000-0000-4000-8000-000000000099",
            "tenant_id": CASES_DATA["tenants"]["tenant_a"],
            "device_id": CASES_DATA["devices"]["device_1"],
            "profile_kind": "user",
            "profile_id": "501",
            "software": {
                "name": "Example Matrix App",
                "publisher": "Example Publisher",
                "bundle_id": "com.example.matrix",
                "purl": None,
                "package_manager": None,
            },
            "sightings": [
                {
                    "kind": "snapshot",
                    "at": "2025-12-30T00:00:00Z",
                    "source": "fleet",
                    "source_namespace": "fleet",
                    "collector_version": "fleet-synthetic-1",
                    "snapshot_id": "40000000-0000-4000-8000-000000000098",
                    "coverage": "complete",
                    "present": True,
                    "version": "1.0.0",
                    "reason": None,
                },
                {
                    "kind": "snapshot",
                    "at": "2026-01-01T00:00:00Z",
                    "source": "fleet",
                    "source_namespace": "fleet",
                    "collector_version": "fleet-synthetic-1",
                    "snapshot_id": "40000000-0000-4000-8000-000000000099",
                    "coverage": coverage_kind,
                    "present": False,
                    "version": None,
                    "reason": (
                        "partial_snapshot" if coverage_kind == "partial" else None
                    ),
                },
            ],
        }
    ]
    doc = model.build_installations_list(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}/installations",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    item = doc["content"]["installations"][0]
    assert item["state"] == expected_state
    assert item["uncertainty"]["removal_implied"] is expected_removed
    if expected_removed:
        assert item["dates"]["removed_at"] == "2026-01-01T00:00:00Z"
    else:
        assert item["dates"]["removed_at"] is None


def test_invariant_explicit_uninstall_supersession_and_stale_removal() -> None:
    # Explicit uninstall older than stale_after_seconds carries stale_removal reason.
    payload = copy.deepcopy(CASES_DATA["base"])
    payload["installations"] = [
        {
            "installation_id": "10000000-0000-4000-8000-000000000077",
            "tenant_id": CASES_DATA["tenants"]["tenant_a"],
            "device_id": CASES_DATA["devices"]["device_1"],
            "profile_kind": "user",
            "profile_id": "501",
            "software": {
                "name": "Example Old Removed App",
                "publisher": "Example Publisher",
                "bundle_id": "com.example.oldremoved",
                "purl": None,
                "package_manager": None,
            },
            "sightings": [
                {
                    "kind": "snapshot",
                    "at": "2025-11-01T00:00:00Z",
                    "source": "osquery",
                    "source_namespace": "osquery",
                    "collector_version": "osquery-synthetic-1",
                    "snapshot_id": "40000000-0000-4000-8000-000000000077",
                    "coverage": "complete",
                    "present": True,
                    "version": "1.0.0",
                    "reason": None,
                },
                {
                    "kind": "uninstall",
                    "at": "2025-11-15T00:00:00Z",
                    "source": "osquery",
                    "source_namespace": "osquery",
                    "collector_version": "osquery-synthetic-1",
                    "snapshot_id": None,
                    "coverage": None,
                    "present": None,
                    "version": None,
                    "reason": "explicit uninstall",
                },
            ],
        }
    ]
    doc = model.build_installations_list(
        payload,
        path=f"/devices/{CASES_DATA['selection_key']}/installations",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
        stale_after_seconds=CASES_DATA["stale_after_seconds"],
    )
    item = doc["content"]["installations"][0]
    assert item["state"] == "removed"
    assert item["uncertainty"]["removal_implied"] is True
    assert item["uncertainty"]["level"] == "medium"
    assert item["uncertainty"]["reasons"] == [
        model.UNCERTAINTY_EXPLICIT_UNINSTALL,
        model.UNCERTAINTY_STALE_REMOVAL,
    ]
    assert item["dates"]["removed_at"] == "2025-11-15T00:00:00Z"


def test_invariant_three_collections_lineage_and_explicit_unverified_catalog() -> None:
    doc = _build_st01_case(CASES_BY_ID["unverified-catalog-match"])
    assert doc["page"]["plane"] == "private_user_device"
    item = doc["content"]["installations"][0]
    assert item["software"]["catalog_status"] == "unverified"
    assert item["software"]["catalog_id"] is None
    assert item["software"]["match_confidence"] is None
    assert "unverified_catalog_match" in _caveat_codes(doc)

    # Lineage preserved on every source claim and evidence entry
    assert item["sources"][0]["source_namespace"] == "osquery"
    assert item["sources"][0]["collector_version"] == "osquery-synthetic-1"
    assert len(item["evidence"]) == 3

    # Unmatched default when catalog_match omitted
    base_doc = _build_st01_case(CASES_BY_ID["authorized-complete"])
    unmatched = next(
        i for i in base_doc["content"]["installations"] if i["state"] == "removed"
    )
    assert unmatched["software"]["catalog_status"] == "unmatched"
    assert unmatched["software"]["catalog_id"] is None
    assert unmatched["software"]["match_confidence"] is None


# --- 4. Fail-closed negative controls & boundary/route checks ---------------


@pytest.mark.parametrize("control", CONTROLS, ids=[control["id"] for control in CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    assert _evaluate_control(control) is True


def test_filtering_sorting_pagination_and_query_cursor_boundaries() -> None:
    key = CASES_DATA["selection_key"]
    parsed_key, query = access.parse_installations_path(
        f"/devices/{key}/installations?profile_kind=work&state=unknown&sort=last_observed&order=desc&page_size=25&q=mail"
    )
    assert parsed_key == key
    assert query.profile_kind == "work"
    assert query.state == "unknown"
    assert query.sort == "last_observed"
    assert query.order == "desc"
    assert query.page_size == 25
    assert query.q == "mail"
    assert "cursor" not in query.to_query()

    with_cursor = query.with_changes(cursor="cur_0123456789abcdef")
    assert with_cursor.cursor == "cur_0123456789abcdef"
    assert "cursor" not in with_cursor.to_query()
    # Changing filter resets cursor; changing only cursor preserves cursor.
    still_cursor = with_cursor.with_changes(cursor="cur_fedcba9876543210")
    assert still_cursor.cursor == "cur_fedcba9876543210"
    reset = still_cursor.with_changes(state="observed")
    assert reset.cursor is None

    with pytest.raises(access.InstallationsListContractError):
        query.with_changes(unknown_field="x")

    # Sorting determinism and pagination across multiple items
    base_case = CASES_BY_ID["authorized-complete"]
    asc_doc = _build_st01_case(
        base_case,
        path=f"/devices/{key}/installations?sort=name&order=asc&page_size=2",
    )
    desc_doc = _build_st01_case(
        base_case,
        path=f"/devices/{key}/installations?sort=name&order=desc&page_size=2",
    )
    assert asc_doc["content"]["pagination"]["has_next"] is True
    assert asc_doc["content"]["pagination"]["total_matching"] == 3
    assert asc_doc["content"]["pagination"]["next_cursor_in_memory"].startswith("cur_")
    assert asc_doc["content"]["pagination"]["cursor_in_url"] is False
    asc_names = [i["software"]["name"] for i in asc_doc["content"]["installations"]]
    desc_names = [i["software"]["name"] for i in desc_doc["content"]["installations"]]
    assert asc_names == ["Example Editor", "Example Legacy Tool"]
    assert desc_names == ["Example Runtime", "Example Legacy Tool"]


def test_boundary_freshness_slow_threshold_and_route_edges() -> None:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    key = CASES_DATA["selection_key"]

    # Freshness boundary: exact stale_after_seconds -> fresh; +1s -> stale; +30s skew -> age 0
    for offset, expected_freshness, expected_age in (
        (-model.STALE_AFTER_SECONDS, "fresh", model.STALE_AFTER_SECONDS),
        (-(model.STALE_AFTER_SECONDS + 1), "stale", model.STALE_AFTER_SECONDS + 1),
        (30, "fresh", 0),
    ):
        payload = copy.deepcopy(CASES_DATA["base"])
        ts_iso = datetime.fromtimestamp(
            CASES_DATA["now"] + offset, tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload["sources"]["osquery"]["refreshed_at"] = ts_iso
        doc = model.build_installations_list(
            payload,
            path=f"/devices/{key}/installations",
            current_tenant_id=tenant_a,
            now=CASES_DATA["now"],
            stale_after_seconds=model.STALE_AFTER_SECONDS,
        )
        osq = next(
            s for s in doc["content"]["visibility"]["sources"] if s["source"] == "osquery"
        )
        assert osq["freshness"] == expected_freshness
        assert osq["age_seconds"] == expected_age

    # Slow threshold boundary: 1499ms -> loading; 1500ms -> slow
    for elapsed_ms, expected_state in (
        (model.SLOW_THRESHOLD_MS - 1, "loading"),
        (model.SLOW_THRESHOLD_MS, "slow"),
    ):
        payload = copy.deepcopy(CASES_DATA["base"])
        payload["request_state"] = {"status": "loading", "elapsed_ms": elapsed_ms}
        doc = model.build_installations_list(
            payload,
            path=f"/devices/{key}/installations",
            current_tenant_id=tenant_a,
            now=CASES_DATA["now"],
        )
        assert doc["content"]["state"] == expected_state
        assert doc["access"]["aria"]["aria_busy"] is True

    # Route and query supplemental negative edges
    for bad_path in (
        None,
        123,
        f"devices/{key}/installations",
        f"/devices/{key}/installations ",
        f"/devices/dev_{'A' * 32}/installations",
        f"/devices/dev_{'0' * 31}/installations",
        f"/devices/dev_{'0' * 33}/installations",
        f"/devices/{key}/installations?q={'a' * (access.MAX_QUERY_VALUE_LENGTH + 1)}",
        f"/devices/{key}/installations?q=bad\x00value",
    ):
        with pytest.raises(access.InstallationsListContractError):
            access.parse_installations_path(bad_path)  # type: ignore[arg-type]

    # Shell WCAG a11y contract compatibility
    shell_contract = shell_a11y.a11y_contract()
    assert shell_a11y.validate_a11y_contract(shell_contract) == ()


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
    assert report["contract"] == "e15-09-installations-list"
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["disposition_states"] == DISPOSITION_STATES
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False

    assert report["exercised"] == {
        "st01_positive_cases": 29,
        "parent_t01_cases": 21,
        "st01_negative_controls": 55,
        "route_security_controls": 11,
        "route_contract_controls": 15,
        "payload_validation_controls": 20,
        "fixture_validation_controls": 6,
        "removal_evidence_negative_controls": 1,
        "denial_privacy_controls": 1,
        "passive_only_controls": 1,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 6
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-"), cid
        assert cid not in seen_ids, cid
        seen_ids.add(cid)
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
