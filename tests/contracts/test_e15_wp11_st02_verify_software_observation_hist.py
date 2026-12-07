"""Offline stdlib-only contract verification suite for UAD-E15-WP11-T01-ST02 (#1162).

Verifies the E15-11 Software Observation History contract
(``docs/architecture/contracts/e15-11-history-software.md``) and parent T01
implementation
(``apps/dashboard/history/software/e15_wp11_present_software_install_sighting_change_history.py``,
#1096) against the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/history/software/``, #1161) and parent T01 fixtures
(``apps/dashboard/history/software/fixtures.json``).

Package-specific invariant verified:
    Order observed changes and expose whether a removal is confirmed or
    coverage unknown.

Testing requirement verified:
    Synthetic reinstall, duplicate source and partial snapshot gap.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or subprocess I/O, synthetic data only. Records explicit unexercised
capabilities (``unknown``, ``not_run``, ``not_supported``) and passive-only /
non-approval invariants (``passive_discovery_only: true``,
``operational_approval_granted: false``) without mutating receipts, fixtures,
or documentation.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import random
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

WORK_ITEM_ID = "UAD-E15-WP11-T01-ST02"
ISSUE_NUMBER = 1162
PARENT_WORK_ITEM_ID = "UAD-E15-WP11-T01"
PARENT_ISSUE_NUMBER = 1096
SIBLING_WORK_ITEM_ID = "UAD-E15-WP11-T01-ST01"
SIBLING_ISSUE_NUMBER = 1161
WP_ID = "UAD-E15-WP11"
WP_ISSUE_NUMBER = 1080

PACKAGE_INVARIANT = (
    "Order observed changes and expose whether a removal is confirmed or coverage unknown."
)

HISTORY_DIR = ROOT / "apps" / "dashboard" / "history" / "software"
MODEL_PATH = (
    HISTORY_DIR / "e15_wp11_present_software_install_sighting_change_history.py"
)
PARENT_FIXTURE_PATH = HISTORY_DIR / "fixtures.json"
PARENT_TESTS_PATH = (
    HISTORY_DIR / "test_e15_wp11_present_software_install_sighting_change_history.py"
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "history" / "software"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = FIXTURE_DIR / "README.md"
ST01_CONTRACT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp11_st01_software_observation_history.py"
)

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e15-11-history-software.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP11-T01-ST02.md"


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


model = _load_unique_module("uad_e15_wp11_st02_model", MODEL_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.installations.list import (  # noqa: E402
    e15_wp09_render_device_scoped_observed_installations_and_access as inst_access,
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ADR_0002_DOC: str = ADR_0002_PATH.read_text(encoding="utf-8")
PLATFORM_MATRIX_DOC: str = PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")

ST01_CASES_DATA: dict[str, Any] = model.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(
    ST01_CONTROLS_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE_DATA: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_ROUTES: list[dict[str, Any]] = ST01_CASES_DATA["routes"]
ST01_STATES: list[dict[str, Any]] = ST01_CASES_DATA["states"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]

PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]
PARENT_ROUTES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["routes"]
PARENT_STATES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["states"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "SoftwareHistorySecurityError": model.SoftwareHistorySecurityError,
    "SoftwareHistoryContractError": model.SoftwareHistoryContractError,
    "InstallationsListContractError": inst_access.InstallationsListContractError,
}

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "pytest",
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
        "command",
        "execute",
        "install",
        "lock",
        "mdm_command",
        "remove",
        "start_compute",
        "uninstall",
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
        "capability_id": "UNEXERCISED-LIVE-BROWSER-DOM-AND-CONTRAST",
        "area": "browser_dom_and_css_contrast",
        "status": "not_run",
        "detail": (
            "ST02 contract verification runs offline in Python stdlib without a "
            "headless browser, DOM engine, or computed CSS contrast measurement; "
            "structural WCAG 2.2 AA landmarks, headings, and ARIA live regions "
            "are verified against the model contract."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-11-history-software.md",
        "contract_keyword": "No browser, DOM, or CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-AND-POSTGRESQL-TRANSPORT",
        "area": "live_http_api_and_postgres_user_data",
        "status": "not_run",
        "detail": (
            "No live HTTP endpoint, collector agent, or PostgreSQL user_data / "
            "software_catalog query executes offline; the view model consumes "
            "recorded synthetic payloads in memory."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-11-history-software.md",
        "contract_keyword": "No live API calls",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "deliverable_path_layout",
        "status": "not_run",
        "detail": (
            "Delivered as a standalone test module at "
            "tests/contracts/test_e15_wp11_st02_verify_software_observation_hist.py "
            "without adding tests/contracts/__init__.py or nested package markers."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-11-history-software.md",
        "contract_keyword": "tests/contracts/uad/e15/history/software/",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-PROMOTION",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Real endpoint collector compatibility across OS and package-manager "
            "targets remains not-yet-verified in project/platform-matrix.yaml."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN",
        "area": "compute_participation_and_imperative_actions",
        "status": "not_supported",
        "detail": (
            "E15-11 software observation history is strictly passive and read-only "
            "(passive_discovery_only=true, operational_approval_granted=false, "
            "actions=[]); compute participation or package install/uninstall "
            "actions are unsupported and require separate policy-controlled opt-in."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)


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
            socket.socket,
            "connect",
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


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _payload(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    return model.apply_patch(copy.deepcopy(fixture["base"]), case["patch"])


def _build(
    fixture: dict[str, Any],
    case: dict[str, Any],
    *,
    path: str | None = None,
    scopes: set[str] | frozenset[str] | None = None,
    as_of: str | None = None,
    late_threshold_seconds: int = 3600,
) -> dict[str, Any]:
    return model.build_software_history(
        _payload(fixture, case),
        path=path or f"/devices/{fixture['selection_key']}/history/software",
        current_tenant_id=fixture["tenants"]["tenant_a"],
        now=fixture["now"],
        scopes=scopes,
        late_threshold_seconds=late_threshold_seconds,
        as_of=as_of,
    )


def _case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["cases"] if c["id"] == case_id)


def _entry(document: dict[str, Any], history_id: str) -> dict[str, Any]:
    return next(
        e
        for e in document["content"]["timeline"]["entries"]
        if e["history_id"] == history_id
    )


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [c["code"] for c in document["content"]["caveats"]]


def _expand_path(fixture: dict[str, Any], path_template: str) -> str:
    return path_template.replace("{selection_key}", fixture["selection_key"])


def _assert_document_common(
    doc: dict[str, Any],
    fixture: dict[str, Any],
    case: dict[str, Any],
) -> None:
    expected = case["expected"]
    assert doc["contract_version"] == model.CONTRACT_VERSION, case["id"]
    assert doc["plane"] == "private_user_device", case["id"]
    assert doc["route"] == {
        "path": f"/devices/{fixture['selection_key']}/history/software",
        "selection_key": fixture["selection_key"],
        "query": "",
        "url_safe": True,
    }, case["id"]
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }, case["id"]
    assert not (_collect_keys(doc) & FORBIDDEN_PASSIVE_KEYS), case["id"]

    assert doc["access"]["status"] == expected["access"], case["id"]
    if "access_code" in expected:
        assert doc["access"]["code"] == expected["access_code"], case["id"]
    assert doc["content"]["state"] == expected["state"], case["id"]
    assert doc["boundary"]["status"] == expected["state"], case["id"]

    codes = _caveat_codes(doc)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)

    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    device_id = fixture["base"]["device"]["device_id"]
    inst_id = fixture["base"]["device"]["records"][0]["installation_id"]
    snap_id = fixture["base"]["device"]["records"][0]["snapshot_id"]
    serialized = json.dumps(doc)
    for raw_id in (tenant_a, tenant_b, device_id, inst_id, snap_id):
        assert raw_id not in serialized, (case["id"], raw_id)

    if expected["access"] != "authorized":
        assert doc["content"]["timeline"] is None, case["id"]
        assert doc["access"]["aria"]["role"] == "alert", case["id"]
        assert doc["access"]["aria"]["aria_live"] == "assertive", case["id"]
        assert len(doc["headings"]) == 1, case["id"]
        return

    assert doc["access"]["aria"]["role"] == "status", case["id"]
    assert doc["access"]["aria"]["aria_live"] == "polite", case["id"]
    assert len(doc["headings"]) == 7, case["id"]
    assert doc["headings"][0] == {
        "level": 1,
        "id": "software-history-heading",
        "text": "Software observation history",
    }

    tl = doc["content"]["timeline"]
    assert tl is not None, case["id"]
    assert tl["continuous_state_assumed"] is False, case["id"]
    assert shell_security.find_private_keys(tl) == [], case["id"]

    entries = tl["entries"]
    assert [e["history_id"] for e in entries] == expected["order"], case["id"]
    late_ids = [e["history_id"] for e in entries if e["late_arrival"]["is_late"]]
    assert late_ids == expected["late_ids"], case["id"]

    if "change_kinds" in expected:
        assert [e["change"]["change_kind"] for e in entries] == expected[
            "change_kinds"
        ], case["id"]

    for key, val in expected.get("summary", {}).items():
        assert tl["summary"][key] == val, (case["id"], key)

    for history_id, check in expected.get("entry_checks", {}).items():
        entry = _entry(doc, history_id)
        if "observed_at" in check:
            assert entry["observed_at"] == check["observed_at"], (
                case["id"],
                history_id,
            )
        if "install_episode" in check:
            assert entry["install_episode"] == check["install_episode"], (
                case["id"],
                history_id,
            )
        if "prior_gap_unconfirmed" in check:
            assert entry["change"]["prior_gap_unconfirmed"] is check[
                "prior_gap_unconfirmed"
            ], (case["id"], history_id)
        for rc_key in (
            "removal_status",
            "removal_confirmed",
            "removal_implied",
            "coverage_status",
            "basis",
        ):
            if rc_key in check:
                assert entry["removal_coverage"][rc_key] == check[rc_key], (
                    case["id"],
                    history_id,
                    rc_key,
                )
        for dup_key, dup_val in check.get("duplicate_source", {}).items():
            assert entry["duplicate_source"][dup_key] == dup_val, (
                case["id"],
                history_id,
                dup_key,
            )
        for st_key, st_val in check.get("same_time", {}).items():
            assert entry["same_time"][st_key] == st_val, (
                case["id"],
                history_id,
                st_key,
            )
        for late_key, late_val in check.get("late_arrival", {}).items():
            assert entry["late_arrival"][late_key] == late_val, (
                case["id"],
                history_id,
                late_key,
            )


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E15-WP11-T01-ST02."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "contract": "e15-11-history-software",
        "contract_version": model.CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "expected_exit_code": 0,
        "all_passed": True,
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_routes": len(ST01_ROUTES),
            "st01_states": len(ST01_STATES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_t01_cases": len(PARENT_CASES),
            "parent_t01_routes": len(PARENT_ROUTES),
            "parent_t01_states": len(PARENT_STATES),
        },
        "assertions_summary": {
            "observed_time_ordering_and_nulls_last": True,
            "confirmed_removal_vs_coverage_unknown": True,
            "synthetic_reinstall_vs_reobserved_after_gap": True,
            "duplicate_source_and_same_time_conflict_preservation": True,
            "late_arrival_revisions_evidence_and_catalog_lineage": True,
            "fail_closed_access_and_zero_identifier_bleed": True,
            "passive_only_and_wcag_semantics": True,
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract documentation, layout, three-collections & stdlib purity ----


def test_contract_doc_layout_and_three_collections_alignment() -> None:
    for required_dir in (HISTORY_DIR, FIXTURE_DIR):
        assert required_dir.is_dir(), required_dir
    for required_file in (
        MODEL_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_CONTRACT_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ADR_0002_PATH,
        PLATFORM_MATRIX_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_file.is_file(), required_file

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for issue_ref in ("#1080", "#1096", "#1161", "#1162"):
        assert issue_ref in CONTRACT_DOC, issue_ref

    assert _extract_doc_block(CONTRACT_DOC, "CHANGE TABLE") == (
        model.render_change_rule_table()
    )
    assert _extract_doc_block(CONTRACT_DOC, "BOUNDARY TABLE") == (
        model.render_boundary_table()
    )
    assert _extract_doc_block(CONTRACT_DOC, "CASE TABLE") == (
        model.render_case_table(PARENT_FIXTURE_DATA)
    )

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "user_data" in CONTRACT_DOC
    assert "software_catalog" in CONTRACT_DOC
    assert "separately authorized action path" in ADR_0002_DOC
    assert "not-yet-verified" in PLATFORM_MATRIX_DOC

    assert "def test_fixture_cases" in PARENT_TESTS_SRC
    assert "def test_synthetic_reinstall_and_confirmed_removals" in PARENT_TESTS_SRC
    assert "def test_document_matches_contract" in PARENT_TESTS_SRC


def test_history_module_is_stdlib_only_and_offline() -> None:
    source = MODEL_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=MODEL_PATH.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert (
                    alias.name not in FORBIDDEN_RUNTIME_IMPORTS
                    and top not in FORBIDDEN_RUNTIME_IMPORTS
                ), f"{MODEL_PATH.name} imports forbidden module {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert (
                node.module not in FORBIDDEN_RUNTIME_IMPORTS
                and top not in FORBIDDEN_RUNTIME_IMPORTS
            ), f"{MODEL_PATH.name} imports from forbidden module {node.module}"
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


def test_fixtures_are_synthetic_complete_and_free_of_secrets() -> None:
    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert data["contract"] == "uad.e15.history.software"
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic"] is True
    assert all(case.get("synthetic") is True and case["id"] for case in ST01_CASES)
    assert all(route.get("synthetic") is True and route["id"] for route in ST01_ROUTES)
    assert all(state.get("synthetic") is True and state["id"] for state in ST01_STATES)
    assert all(ctrl.get("synthetic") is True and ctrl["id"] for ctrl in ST01_CONTROLS)
    assert len({case["id"] for case in ST01_CASES}) == len(ST01_CASES)
    assert len({ctrl["id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)

    required_case_categories = {
        "chronological_ordering",
        "synthetic_reinstall",
        "confirmed_removal",
        "partial_snapshot_gap",
        "duplicate_source",
        "same_time_conflict",
        "late_arrival",
        "revision_lineage",
        "evidence_lineage",
        "catalog_matching",
        "boundary_state",
        "access_denial",
    }
    assert required_case_categories <= {case["category"] for case in ST01_CASES}

    required_control_categories = {
        "route_security",
        "route_contract",
        "record_security",
        "payload_validation",
        "fixture_validation",
        "denial_privacy_invariant",
        "passive_only_invariant",
    }
    assert required_control_categories == {ctrl["category"] for ctrl in ST01_CONTROLS}

    parent_case_ids = {case["id"] for case in PARENT_CASES}
    st01_case_ids = {case["id"] for case in ST01_CASES}
    assert parent_case_ids <= st01_case_ids

    for path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(raw), f"Unexpected secret pattern in {path.name}"


# --- 2. Positive golden cases (ST01 + parent T01) ----------------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_software_history_cases(case: dict[str, Any]) -> None:
    before = copy.deepcopy(ST01_CASES_DATA["base"])
    doc = _build(ST01_CASES_DATA, case)
    assert ST01_CASES_DATA["base"] == before, case["id"]
    _assert_document_common(doc, ST01_CASES_DATA, case)


@pytest.mark.parametrize("case", PARENT_CASES, ids=[c["id"] for c in PARENT_CASES])
def test_parent_t01_software_history_cases(case: dict[str, Any]) -> None:
    before = copy.deepcopy(PARENT_FIXTURE_DATA["base"])
    doc = _build(PARENT_FIXTURE_DATA, case)
    assert PARENT_FIXTURE_DATA["base"] == before, case["id"]
    _assert_document_common(doc, PARENT_FIXTURE_DATA, case)


@pytest.mark.parametrize("route_case", ST01_ROUTES, ids=[r["id"] for r in ST01_ROUTES])
def test_st01_route_cases(route_case: dict[str, Any]) -> None:
    route = model.parse_history_route(_expand_path(ST01_CASES_DATA, route_case["path"]))
    expected = route_case["expected"]
    assert expected["valid"] is True
    assert route.selection_key == ST01_CASES_DATA["selection_key"]
    assert route.canonical_query() == expected["canonical_query"]


@pytest.mark.parametrize(
    "route_case", PARENT_ROUTES, ids=[r["id"] for r in PARENT_ROUTES]
)
def test_parent_t01_route_cases(route_case: dict[str, Any]) -> None:
    path = _expand_path(PARENT_FIXTURE_DATA, route_case["path"])
    expected = route_case["expected"]
    if expected.get("error") == "private_value_in_url":
        with pytest.raises(model.SoftwareHistorySecurityError) as exc_info:
            model.parse_history_route(path)
        assert exc_info.value.code == "private_value_in_url"
    elif expected.get("error") == "contract":
        with pytest.raises(model.SoftwareHistoryContractError) as exc_info:
            model.parse_history_route(path)
        assert not isinstance(exc_info.value, model.SoftwareHistorySecurityError)
    else:
        assert expected["valid"] is True
        route = model.parse_history_route(path)
        assert route.selection_key == PARENT_FIXTURE_DATA["selection_key"]
        assert route.canonical_query() == expected["canonical_query"]


@pytest.mark.parametrize("state_case", ST01_STATES, ids=[s["id"] for s in ST01_STATES])
def test_st01_boundary_state_cases(state_case: dict[str, Any]) -> None:
    state = model.classify_boundary_state(**state_case["kwargs"])
    expected = state_case["expected"]
    assert state["status"] == expected["status"], state_case["id"]
    assert state["aria_busy"] is expected["aria_busy"], state_case["id"]
    assert state["aria"]["aria_live"] == expected["politeness"], state_case["id"]
    assert state["aria"]["aria_atomic"] is True, state_case["id"]
    assert state["retryable"] is expected["retryable"], state_case["id"]
    if "code" in expected:
        assert state["code"] == expected["code"], state_case["id"]


@pytest.mark.parametrize(
    "state_case", PARENT_STATES, ids=[s["id"] for s in PARENT_STATES]
)
def test_parent_t01_boundary_state_cases(state_case: dict[str, Any]) -> None:
    state = model.classify_boundary_state(**state_case["kwargs"])
    expected = state_case["expected"]
    assert state["status"] == expected["status"], state_case["id"]
    assert state["aria_busy"] is expected["aria_busy"], state_case["id"]
    assert state["aria"]["aria_live"] == expected["politeness"], state_case["id"]
    assert state["aria"]["aria_atomic"] is True, state_case["id"]
    assert state["retryable"] is expected["retryable"], state_case["id"]
    if "code" in expected:
        assert state["code"] == expected["code"], state_case["id"]


# --- 3. Package-specific invariants & deep semantic verification -------------


def test_invariant_deterministic_observed_time_ordering_and_nulls_last() -> None:
    # UTC offset normalization (+02:00 and -05:00 resolving to the same UTC instant)
    payload = _payload(ST01_CASES_DATA, _case(ST01_CASES_DATA, "chronological-sightings-and-upgrade"))
    payload["device"]["records"][0]["observed_at"] = "2026-03-01T12:00:00+02:00"
    payload["device"]["records"][0]["ingested_at"] = "2026-03-01T12:00:10+02:00"
    payload["device"]["records"][1]["observed_at"] = "2026-03-02T05:00:00-05:00"
    payload["device"]["records"][1]["ingested_at"] = "2026-03-02T05:00:15-05:00"

    doc = model.build_software_history(
        payload,
        path=f"/devices/{ST01_CASES_DATA['selection_key']}/history/software",
        current_tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
        now=ST01_CASES_DATA["now"],
    )
    entries = doc["content"]["timeline"]["entries"]
    assert [e["observed_at"] for e in entries] == [
        "2026-03-01T10:00:00Z",
        "2026-03-02T10:00:00Z",
    ]
    assert [e["ingested_at"] for e in entries] == [
        "2026-03-01T10:00:10Z",
        "2026-03-02T10:00:15Z",
    ]
    assert doc["content"]["timeline"]["continuous_state_assumed"] is False

    # Input order independence across shuffled records
    late_case = _case(ST01_CASES_DATA, "late-arrival-sighting")
    baseline = _build(ST01_CASES_DATA, late_case)
    shuffled = _payload(ST01_CASES_DATA, late_case)
    random.Random(1162).shuffle(shuffled["device"]["records"])
    rebuilt = model.build_software_history(
        shuffled,
        path=f"/devices/{ST01_CASES_DATA['selection_key']}/history/software",
        current_tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
        now=ST01_CASES_DATA["now"],
    )
    assert rebuilt["content"]["timeline"] == baseline["content"]["timeline"]

    # Unknown observed_at stays null, is placed last (NULLS LAST), and stays coverage_unknown
    unk_doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, "unknown-observed-time"))
    last = unk_doc["content"]["timeline"]["entries"][-1]
    assert last["history_id"] == "s_no_time"
    assert last["observed_at"] is None
    assert last["observed_time_status"] == "unknown"
    assert last["late_arrival"]["is_late"] is False
    assert last["late_arrival"]["label"] == "Observed time unknown"
    assert last["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert last["removal_coverage"]["removal_confirmed"] is False
    assert last["removal_coverage"]["basis"] == "unknown_observed_time"
    assert last["change"]["change_kind"] == "unscheduled_observed_time"
    assert "unknown_observed_time:s_no_time" in _caveat_codes(unk_doc)


def test_invariant_confirmed_removal_vs_coverage_unknown() -> None:
    # 1. Explicit verified uninstall -> confirmed removal
    reinst_doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, "synthetic-reinstall"))
    e_uninst = _entry(reinst_doc, "s_uninstall")
    assert e_uninst["removal_coverage"]["removal_status"] == "confirmed"
    assert e_uninst["removal_coverage"]["removal_confirmed"] is True
    assert e_uninst["removal_coverage"]["removal_implied"] is True
    assert e_uninst["removal_coverage"]["coverage_status"] == "confirmed"
    assert e_uninst["removal_coverage"]["basis"] == "explicit_uninstall"

    # 2. Verified complete absent snapshot on complete profile with ok/granted source -> confirmed
    abs_doc = _build(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "complete-absence-confirmed-removal")
    )
    e_abs = _entry(abs_doc, "s_absent_complete")
    assert e_abs["removal_coverage"]["removal_status"] == "confirmed"
    assert e_abs["removal_coverage"]["removal_confirmed"] is True
    assert e_abs["removal_coverage"]["basis"] == "complete_snapshot_absence"
    assert (
        abs_doc["content"]["timeline"]["removal_assessments"][0]["removal_status"]
        == "confirmed"
    )

    # 3. Complete absence without any prior present sighting -> confirmed absence with null install_episode
    never_doc = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "complete-absence-without-prior-present"),
    )
    e_never = _entry(never_doc, "s_never_seen")
    assert e_never["install_episode"] is None
    assert e_never["change"]["change_kind"] == "removed_confirmed"
    assert e_never["removal_coverage"]["removal_status"] == "confirmed"
    assert e_never["removal_coverage"]["removal_confirmed"] is True
    assert e_never["removal_coverage"]["coverage_status"] == "confirmed"
    assert e_never["removal_coverage"]["basis"] == "complete_snapshot_absence"

    # 4. All coverage_unknown triggers never confirm or imply removal
    unknown_cases = (
        ("partial-snapshot-gap", "s_gap", "partial_snapshot_gap"),
        ("limited-work-profile-gap", "s_work_absent", "limited_work_profile"),
        ("permission-lost-coverage-unknown", "s_perm_lost", "permission_lost"),
        ("unverified-removal-claim", "s_unverified_uninst", "unverified_removal_claim"),
        ("same-time-presence-conflict", "s_conflict", "same_time_presence_conflict"),
    )
    for case_id, history_id, expected_basis in unknown_cases:
        doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, case_id))
        entry = _entry(doc, history_id)
        rc = entry["removal_coverage"]
        assert rc["removal_status"] == "coverage_unknown", case_id
        assert rc["removal_confirmed"] is False, case_id
        assert rc["removal_implied"] is False, case_id
        assert rc["coverage_status"] == "unknown", case_id
        assert rc["basis"] == expected_basis, case_id
        assert f"coverage_unknown:{history_id}" in _caveat_codes(doc), case_id

    # 5. Unsupported snapshot also stays coverage_unknown
    retract_doc = _build(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "revision-retraction-preserved")
    )
    e_ret = _entry(retract_doc, "s1_retract")
    assert e_ret["status"] == "unsupported"
    assert e_ret["removal_coverage"]["removal_status"] == "coverage_unknown"
    assert e_ret["removal_coverage"]["removal_confirmed"] is False
    assert e_ret["removal_coverage"]["basis"] == "unsupported_observation"


def test_invariant_synthetic_reinstall_vs_reobserved_after_gap() -> None:
    # Single reinstall episode
    doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, "synthetic-reinstall"))
    tl = doc["content"]["timeline"]
    assert tl["summary"]["confirmed_removal_count"] == 1
    assert tl["summary"]["reinstall_count"] == 1
    assert _entry(doc, "s1")["install_episode"] == 1
    assert _entry(doc, "s2")["change"]["change_kind"] == "version_changed"
    assert _entry(doc, "s2")["change"]["previous_version"] == "1.0.0"
    assert _entry(doc, "s_uninstall")["removal_coverage"]["removal_confirmed"] is True
    assert _entry(doc, "s_reinstall")["install_episode"] == 2
    assert _entry(doc, "s_reinstall")["change"]["change_kind"] == "reinstalled"

    # Multi-episode reinstall preserving both complete-absence and uninstall removals
    multi_doc = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "synthetic-reinstall-multi-episode-after-complete-absence"),
    )
    multi_tl = multi_doc["content"]["timeline"]
    assert multi_tl["summary"]["confirmed_removal_count"] == 2
    assert multi_tl["summary"]["reinstall_count"] == 2
    assert (
        _entry(multi_doc, "s_absent_ep1")["removal_coverage"]["basis"]
        == "complete_snapshot_absence"
    )
    assert _entry(multi_doc, "s_reinstall_ep2")["install_episode"] == 2
    assert (
        _entry(multi_doc, "s_uninst_ep2")["removal_coverage"]["basis"]
        == "explicit_uninstall"
    )
    assert _entry(multi_doc, "s_reinstall_ep3")["install_episode"] == 3
    assert multi_tl["removal_assessments"][0]["install_episodes"] == 3

    # Re-observation after partial gap stays episode 1 with prior_gap_unconfirmed=True
    gap_doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, "partial-snapshot-gap"))
    gap_tl = gap_doc["content"]["timeline"]
    e_reobs = _entry(gap_doc, "s_reobserved")
    assert e_reobs["change"]["change_kind"] == "reobserved_after_gap"
    assert e_reobs["change"]["prior_gap_unconfirmed"] is True
    assert e_reobs["install_episode"] == 1
    assert gap_tl["summary"]["reinstall_count"] == 0
    assert gap_tl["summary"]["partial_gap_count"] == 1


def test_invariant_duplicate_source_corroboration_and_same_time_conflicts() -> None:
    dup_doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, "duplicate-source"))
    dup_tl = dup_doc["content"]["timeline"]
    assert [e["history_id"] for e in dup_tl["entries"]] == ["s1", "s_dup", "s2"]
    assert dup_tl["summary"]["duplicate_source_count"] == 1
    assert _entry(dup_doc, "s1")["duplicate_source"]["duplicate_role"] == "primary"
    assert _entry(dup_doc, "s_dup")["duplicate_source"]["duplicate_role"] == "duplicate"
    assert _entry(dup_doc, "s_dup")["duplicate_source"]["distinct_source_count"] == 1
    assert _entry(dup_doc, "s_dup")["duplicate_source"]["agreement"] == "agreed"
    assert _entry(dup_doc, "s_dup")["change"]["change_kind"] == "duplicate_source_sighting"
    assert "duplicate_source:s_dup" in _caveat_codes(dup_doc)
    assert dup_tl["removal_assessments"][0]["has_duplicate_source"] is True
    assert dup_tl["removal_assessments"][0]["distinct_sources"] == ["fleet", "osquery"]

    corrob_doc = _build(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "corroborated-same-time-sighting")
    )
    corrob_tl = corrob_doc["content"]["timeline"]
    assert corrob_tl["summary"]["duplicate_source_count"] == 0
    e_corr = _entry(corrob_doc, "s_corroborated")
    assert e_corr["change"]["change_kind"] == "corroborated_sighting"
    assert e_corr["same_time"]["agreement"] == "agreed"
    assert e_corr["same_time"]["distinct_sources"] == ["fleet", "osquery"]

    pres_doc = _build(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "same-time-presence-conflict")
    )
    assert _entry(pres_doc, "s2")["present"] is True
    assert _entry(pres_doc, "s_conflict")["present"] is False
    assert _entry(pres_doc, "s2")["same_time"]["agreement"] == "disagreed"
    assert _entry(pres_doc, "s_conflict")["same_time"]["agreement"] == "disagreed"
    assert (
        _entry(pres_doc, "s2")["removal_coverage"]["removal_status"]
        == "coverage_unknown"
    )
    assert (
        _entry(pres_doc, "s_conflict")["removal_coverage"]["removal_status"]
        == "coverage_unknown"
    )
    assert _entry(pres_doc, "s_conflict")["change"]["change_kind"] == "same_time_conflict"

    ver_doc = _build(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "same-time-version-conflict")
    )
    assert _entry(ver_doc, "s2")["version"] == "1.2.0"
    assert _entry(ver_doc, "s_ver_conflict")["version"] == "1.2.1"
    assert _entry(ver_doc, "s_ver_conflict")["same_time"]["agreement"] == "disagreed"
    assert (
        _entry(ver_doc, "s_ver_conflict")["change"]["change_kind"]
        == "same_time_conflict"
    )


def test_invariant_late_arrivals_revisions_evidence_catalog_and_profiles() -> None:
    # Late arrival reasons and threshold boundary (delay == threshold is on-time; +1s is late)
    late_doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, "late-arrival-sighting"))
    late_entry = _entry(late_doc, "s_late")
    assert late_entry["late_arrival"]["is_late"] is True
    assert late_entry["late_arrival"]["label"] == "Late arrival"
    assert late_entry["late_arrival"]["reasons"] == [
        "out_of_order_ingestion",
        "delayed_ingestion",
    ]

    exact_threshold_doc = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "chronological-sightings-and-upgrade"),
        late_threshold_seconds=15,
    )
    assert _entry(exact_threshold_doc, "s2")["late_arrival"]["is_late"] is False
    over_threshold_doc = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "chronological-sightings-and-upgrade"),
        late_threshold_seconds=14,
    )
    assert _entry(over_threshold_doc, "s2")["late_arrival"]["reasons"] == [
        "delayed_ingestion"
    ]

    as_of_doc = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "chronological-sightings-and-upgrade"),
        as_of="2026-03-02T00:00:00Z",
    )
    assert "ingested_after_as_of" in _entry(as_of_doc, "s2")["late_arrival"]["reasons"]

    # Revision correction & retraction preserve prior record
    corr_doc = _build(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "revision-correction-preserved")
    )
    assert _entry(corr_doc, "s1")["is_current_revision"] is False
    assert _entry(corr_doc, "s1")["superseded_by"] == "s1_rev2"
    assert _entry(corr_doc, "s1_rev2")["is_current_revision"] is True
    assert _entry(corr_doc, "s1_rev2")["change"]["change_kind"] == "corrected"

    retract_doc = _build(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "revision-retraction-preserved")
    )
    assert _entry(retract_doc, "s1")["superseded_by"] == "s1_retract"
    assert _entry(retract_doc, "s1_retract")["change"]["change_kind"] == "retracted"

    # Expired evidence (including expires_at == now boundary) withholds raw_ref_id
    exp_doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, "expired-evidence"))
    ev = _entry(exp_doc, "s1")["evidence"]
    assert ev["raw_ref_status"] == "expired"
    assert ev["raw_ref_id"] is None
    assert ev["expired"] is True
    assert ev["lineage_preserved"] is True
    assert ev["collector_version"] == "osquery-synthetic-1.0.0"
    assert ev["schema_version"] == "1.0.0"
    assert ev["checksum"] == "sha256:synthetic-test-digest-s1"
    assert "ref_synthetic_s1" not in json.dumps(exp_doc)

    eq_payload = _payload(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "chronological-sightings-and-upgrade")
    )
    eq_payload["device"]["records"][0]["evidence"]["expires_at"] = ST01_CASES_DATA["now"]
    eq_exp_doc = model.build_software_history(
        eq_payload,
        path=f"/devices/{ST01_CASES_DATA['selection_key']}/history/software",
        current_tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
        now=ST01_CASES_DATA["now"],
    )
    assert _entry(eq_exp_doc, "s1")["evidence"]["expired"] is True
    assert _entry(eq_exp_doc, "s1")["evidence"]["raw_ref_id"] is None

    # Unresolved catalog match kept distinct without merging
    unres_doc = _build(
        ST01_CASES_DATA, _case(ST01_CASES_DATA, "unresolved-catalog-match")
    )
    cm = unres_doc["content"]["timeline"]["catalog_matches"]
    assert cm["unresolved_kept_distinct"] is True
    assert cm["unresolved"][0]["merged"] is False
    assert len(cm["unresolved"][0]["candidates"]) == 2

    # Profile separation (user vs work for identical software) + query filtering
    work_case = _case(ST01_CASES_DATA, "limited-work-profile-gap")
    work_payload = _payload(ST01_CASES_DATA, work_case)
    work_payload["device"]["records"][2]["software"] = copy.deepcopy(
        work_payload["device"]["records"][0]["software"]
    )
    work_payload["device"]["records"][3]["software"] = copy.deepcopy(
        work_payload["device"]["records"][0]["software"]
    )
    work_doc = model.build_software_history(
        work_payload,
        path=f"/devices/{ST01_CASES_DATA['selection_key']}/history/software",
        current_tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
        now=ST01_CASES_DATA["now"],
    )
    by_kind = {
        a["profile_kind"]: a for a in work_doc["content"]["timeline"]["removal_assessments"]
    }
    assert by_kind["user"]["removal_status"] == "not_removed"
    assert by_kind["work"]["removal_status"] == "coverage_unknown"

    filtered_work = _build(
        ST01_CASES_DATA,
        work_case,
        path=f"/devices/{ST01_CASES_DATA['selection_key']}/history/software?profile_kind=work",
    )
    assert [e["history_id"] for e in filtered_work["content"]["timeline"]["entries"]] == [
        "s_work_present",
        "s_work_absent",
    ]
    filtered_unknown = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "partial-snapshot-gap"),
        path=(
            f"/devices/{ST01_CASES_DATA['selection_key']}"
            "/history/software?removal_status=coverage_unknown"
        ),
    )
    assert [
        e["history_id"] for e in filtered_unknown["content"]["timeline"]["entries"]
    ] == ["s_gap"]
    filtered_late = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "late-arrival-sighting"),
        path=f"/devices/{ST01_CASES_DATA['selection_key']}/history/software?late_only=true",
    )
    assert [e["history_id"] for e in filtered_late["content"]["timeline"]["entries"]] == [
        "s_late"
    ]


def test_invariant_access_boundaries_opaque_handles_and_wcag_semantics() -> None:
    scope_denied = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "chronological-sightings-and-upgrade"),
        scopes={"catalog:read"},
    )
    assert scope_denied["access"]["status"] == "denied"
    assert scope_denied["access"]["code"] == "missing_scope"
    assert scope_denied["content"]["timeline"] is None
    assert scope_denied["access"]["aria"]["role"] == "alert"
    assert scope_denied["access"]["aria"]["aria_live"] == "assertive"

    doc = _build(
        ST01_CASES_DATA,
        _case(ST01_CASES_DATA, "chronological-sightings-and-upgrade"),
    )
    entry = _entry(doc, "s1")
    assert re.fullmatch(r"inst_[0-9a-f]{16}", entry["installation_key"])
    assert re.fullmatch(r"prof_[0-9a-f]{16}", entry["profile_key"])
    assert re.fullmatch(r"snap_[0-9a-f]{16}", entry["snapshot_key"])

    shell_contract = shell_a11y.a11y_contract()
    assert shell_a11y.validate_a11y_contract(shell_contract) == ()
    assert doc["page"]["main_landmark"] == "main-content"
    assert doc["page"]["skip_link"] == dict(shell_a11y.SKIP_LINK)
    assert doc["page"]["landmarks"] == [dict(item) for item in shell_a11y.LANDMARKS]
    assert doc["live_regions"] == [dict(item) for item in shell_a11y.LIVE_REGIONS]
    assert doc["wcag"]["list_role"] == "list"
    assert doc["wcag"]["listitem_role"] == "listitem"
    assert doc["wcag"]["status_text_not_color_only"] is True
    assert doc["wcag"]["target_size_px"] == 44
    assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}


# --- 4. Negative controls & boundary capacity guards -------------------------


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["id"] for c in ST01_CONTROLS])
def test_st01_negative_controls(control: dict[str, Any]) -> None:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_history_route(_expand_path(ST01_CASES_DATA, control["path"]))
        assert exc_info.value.code == control["expected_code"]

    elif category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_history_route(_expand_path(ST01_CASES_DATA, control["path"]))
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, model.SoftwareHistorySecurityError)

    elif category == "record_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        bad_payload = model.apply_patch(
            copy.deepcopy(ST01_CASES_DATA["base"]), control["patch"]
        )
        with pytest.raises(expected_exc) as exc_info:
            model.build_software_history(
                bad_payload,
                path=f"/devices/{ST01_CASES_DATA['selection_key']}/history/software",
                current_tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
                now=ST01_CASES_DATA["now"],
            )
        assert exc_info.value.code == control["expected_code"]

    elif category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        base_case_id = control.get("base_case")
        base_payload = (
            _payload(ST01_CASES_DATA, _case(ST01_CASES_DATA, base_case_id))
            if base_case_id is not None
            else copy.deepcopy(ST01_CASES_DATA["base"])
        )
        bad_payload = model.apply_patch(base_payload, control["patch"])
        with pytest.raises(expected_exc):
            model.build_software_history(
                bad_payload,
                path=f"/devices/{ST01_CASES_DATA['selection_key']}/history/software",
                current_tenant_id=ST01_CASES_DATA["tenants"]["tenant_a"],
                now=ST01_CASES_DATA["now"],
                late_threshold_seconds=control.get("late_threshold_seconds", 3600),
            )

    elif category == "fixture_validation":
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

    elif category == "denial_privacy_invariant":
        for case_id in control["denied_case_ids"]:
            doc = _build(ST01_CASES_DATA, _case(ST01_CASES_DATA, case_id))
            assert doc["access"]["status"] == "denied", case_id
            assert doc["content"]["state"] == "denied", case_id
            assert doc["content"]["timeline"] is None, case_id
            assert doc["access"]["aria"]["role"] == "alert", case_id
            assert doc["access"]["aria"]["aria_live"] == "assertive", case_id
            serialized = json.dumps(doc)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)

    elif category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in ST01_CASES:
            doc = _build(ST01_CASES_DATA, case)
            assert doc["capabilities"] == {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "actions": [],
            }, case["id"]
            assert not (_collect_keys(doc) & forbidden), case["id"]

    else:
        raise AssertionError(f"Unexpected negative control category: {category!r}")


def test_supplemental_boundary_limits_and_fail_closed_guards() -> None:
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]
    path = f"/devices/{ST01_CASES_DATA['selection_key']}/history/software"
    now = ST01_CASES_DATA["now"]

    # Route edge cases
    for bad_route in (None, 42, f"/devices/{ST01_CASES_DATA['selection_key']}/history/software "):
        with pytest.raises(model.SoftwareHistoryContractError):
            model.parse_history_route(bad_route)  # type: ignore[arg-type]

    # Boolean now / invalid as_of / boolean late_threshold_seconds fail closed
    base = copy.deepcopy(ST01_CASES_DATA["base"])
    with pytest.raises(model.SoftwareHistoryContractError):
        model.build_software_history(base, path=path, current_tenant_id=tenant_a, now=True)  # type: ignore[arg-type]
    with pytest.raises(model.SoftwareHistoryContractError):
        model.build_software_history(
            base, path=path, current_tenant_id=tenant_a, now=now, as_of="2026-03-02"
        )
    with pytest.raises(model.SoftwareHistoryContractError):
        model.build_software_history(
            base,
            path=path,
            current_tenant_id=tenant_a,
            now=now,
            late_threshold_seconds=True,  # type: ignore[arg-type]
        )

    # Exact MAX_SOURCES (10) succeeds; MAX_SOURCES + 1 fails closed
    sources_ok = copy.deepcopy(base)
    sources_ok["device"]["sources"] = {
        f"src_{idx}": {
            "status": "ok",
            "refreshed_at": "2026-03-09T23:00:00Z",
            "expected": True,
            "permission_state": "granted",
        }
        for idx in range(model.MAX_SOURCES)
    }
    for rec in sources_ok["device"]["records"]:
        rec["source"] = "src_0"
    ok_doc = model.build_software_history(
        sources_ok, path=path, current_tenant_id=tenant_a, now=now
    )
    assert len(ok_doc["content"]["timeline"]["sources"]) == model.MAX_SOURCES

    sources_too_many = copy.deepcopy(sources_ok)
    sources_too_many["device"]["sources"][f"src_{model.MAX_SOURCES}"] = {
        "status": "ok",
        "refreshed_at": "2026-03-09T23:00:00Z",
        "expected": True,
        "permission_state": "granted",
    }
    with pytest.raises(model.SoftwareHistoryContractError):
        model.build_software_history(
            sources_too_many, path=path, current_tenant_id=tenant_a, now=now
        )

    # Exact MAX_PROFILES (20) succeeds; MAX_PROFILES + 1 fails closed
    profiles_ok = copy.deepcopy(base)
    profiles_ok["device"]["profiles"] = [
        {
            "profile_kind": "user",
            "profile_id": f"profile-user-synthetic-{idx}",
            "label": f"Profile {idx}",
            "visibility": "complete",
        }
        for idx in range(model.MAX_PROFILES)
    ]
    for rec in profiles_ok["device"]["records"]:
        rec["profile_id"] = "profile-user-synthetic-0"
    prof_doc = model.build_software_history(
        profiles_ok, path=path, current_tenant_id=tenant_a, now=now
    )
    assert len(prof_doc["content"]["timeline"]["profiles"]) == model.MAX_PROFILES

    profiles_too_many = copy.deepcopy(profiles_ok)
    profiles_too_many["device"]["profiles"].append(
        {
            "profile_kind": "user",
            "profile_id": f"profile-user-synthetic-{model.MAX_PROFILES}",
            "label": "Extra Profile",
            "visibility": "complete",
        }
    )
    with pytest.raises(model.SoftwareHistoryContractError):
        model.build_software_history(
            profiles_too_many, path=path, current_tenant_id=tenant_a, now=now
        )

    # Missing fixture file fails closed
    with tempfile.TemporaryDirectory() as directory:
        with pytest.raises(model.SoftwareHistoryContractError):
            model.load_fixture(Path(directory) / "missing.json")


# --- 5. Scoped verification report & explicit unexercised capabilities -------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["contract"] == "e15-11-history-software"
    assert report["contract_version"] == model.CONTRACT_VERSION
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True

    assert report["exercised"] == {
        "st01_cases": 25,
        "st01_routes": 6,
        "st01_states": 8,
        "st01_negative_controls": 53,
        "parent_t01_cases": 20,
        "parent_t01_routes": 19,
        "parent_t01_states": 8,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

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
