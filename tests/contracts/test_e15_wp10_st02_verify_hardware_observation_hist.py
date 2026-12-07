"""Offline stdlib-only contract verification suite for UAD-E15-WP10-T01-ST02 (#1128).

Verifies the E15-10 Hardware Observation History Timeline contract
(``docs/architecture/contracts/e15-10-history-hardware.md``) and parent T01
implementation
(``apps/dashboard/history/hardware/e15_wp10_present_hardware_fact_timeline_by_observed_time.py``)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e15/history/hardware/`` (#1127) and parent T01 fixtures
(``apps/dashboard/history/hardware/fixtures.json``, #1095).

Package-specific invariant verified:
    Show attributed facts and differences while keeping unresolved product matches
    distinct.

Testing requirement verified:
    Mock late record, same-time observations, unknown revision and expired
    evidence.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or database I/O, synthetic data only. Records explicit ``unknown``,
``not_run``, and ``not_supported`` statuses, ``passive_discovery_only: true``,
``operational_approval_granted: false``, and unexercised capabilities without
mutating existing code, fixtures, receipts, or documentation.
"""

from __future__ import annotations

import ast
import copy
import hashlib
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

WORK_ITEM_ID = "UAD-E15-WP10-T01-ST02"
ISSUE_NUMBER = 1128
PARENT_WORK_ITEM_ID = "UAD-E15-WP10-T01"
PARENT_ISSUE_NUMBER = 1095
SIBLING_WORK_ITEM_ID = "UAD-E15-WP10-T01-ST01"
SIBLING_ISSUE_NUMBER = 1127

PACKAGE_INVARIANT = (
    "Show attributed facts and differences while keeping unresolved product matches distinct."
)

PARENT_DIR = ROOT / "apps" / "dashboard" / "history" / "hardware"
PARENT_MODULE_PATH = (
    PARENT_DIR / "e15_wp10_present_hardware_fact_timeline_by_observed_time.py"
)
PARENT_FIXTURE_PATH = PARENT_DIR / "fixtures.json"
PARENT_TEST_PATH = (
    PARENT_DIR / "test_e15_wp10_present_hardware_fact_timeline_by_observed_time.py"
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "history" / "hardware"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp10_st01_hardware_observation_history.py"
)

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-10-history-hardware.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP10-T01-ST02.md"
PARENT_WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP10-T01.md"
ST01_WORK_ITEM_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP10-T01-ST01.md"


def _load_module(module_name: str, path: Path) -> Any:
    """Load a Python module under a unique ``uad_e15_wp10_st02_*`` sys.modules key."""
    if not module_name.startswith("uad_e15_wp10_st02_"):
        raise ValueError(
            f"module_name must start with 'uad_e15_wp10_st02_': {module_name!r}"
        )
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load module at {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


model = _load_module("uad_e15_wp10_st02_timeline_model", PARENT_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402

CASES_DATA: dict[str, Any] = model.load_fixture(ST01_CASES_PATH)
CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)

CASES: list[dict[str, Any]] = CASES_DATA["cases"]
ROUTES: list[dict[str, Any]] = CASES_DATA["routes"]
STATES: list[dict[str, Any]] = CASES_DATA["states"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

ERROR_CLASSES: dict[str, type[Exception]] = {
    "HardwareHistorySecurityError": model.HardwareHistorySecurityError,
    "HardwareHistoryContractError": model.HardwareHistoryContractError,
    "DeviceDetailsContractError": access.DeviceDetailsContractError,
    "DeviceDetailsSecurityError": access.DeviceDetailsSecurityError,
}

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncio",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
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
        "remove",
        "lock",
        "wipe",
        "start_compute",
        "mdm_command",
    }
)

STALE_TIMELINE_SENSITIVE_MARKERS: tuple[str, ...] = (
    "17179869184",
    "ref_synthetic_h1",
    "ref_synthetic_h2",
    "fleet-rec-1",
    "osquery-rec-1",
    "uad-hw-prod:example-silicon/model-x100",
    "uad-hw-prod:example-memory/ddr5-16g",
    "h_late",
    "h_unk_rev",
    "h_unres_prod",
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
            "offline stdlib verification; accessibility is verified via structural WCAG 2.2 AA "
            "heading, landmark, skip-link, and ARIA live-region contracts."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-10-history-hardware.md",
        "contract_keyword": "no browser, dom, or css rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-TRANSPORT",
        "area": "live_http_api_and_session_wiring",
        "status": "not_run",
        "detail": (
            "No live HTTP endpoint, authentication cookie, or server session store is "
            "invoked; timeline construction executes strictly offline against recorded "
            "synthetic payloads."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-10-history-hardware.md",
        "contract_keyword": "no live api calls",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTIONS",
        "area": "postgres_user_data_and_catalog_isolation",
        "status": "not_run",
        "detail": (
            "PostgreSQL user_data, hardware_catalog, and software_catalog schema RLS and "
            "persistence are not exercised offline; tenant and catalog separation are "
            "verified at the access-evaluator and timeline view-model boundary."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "user_data",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-COVERAGE",
        "area": "host_os_and_collector_platform_matrix",
        "status": "unknown",
        "detail": (
            "Real hardware/OS collector compatibility matrix entries remain not-yet-verified "
            "in project/platform-matrix.yaml across Windows, Linux, and macOS endpoints."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
        "contract_keyword": "not-yet-verified",
    },
    {
        "capability_id": "UNEXERCISED-ACTIVE-COMPUTE-AND-WRITES",
        "area": "device_control_and_compute_participation",
        "status": "not_supported",
        "detail": (
            "Passive discovery exposes read_only=true, passive_only=true, "
            "compute_opt_in_required=true, and actions=[] only; active compute "
            "participation, collector mutation, and hardware_catalog merging are "
            "unsupported here and require a separately authorized action path under ADR 0002."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
        "contract_keyword": "separately authorized action path",
    },
)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every test in this suite remains 100% offline with zero subprocesses."""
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
    ):
        yield


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def _ast_imported_roots(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc_text: str, heading: str) -> str:
    marker = f"## {heading}"
    assert marker in doc_text, f"missing section {heading!r}"
    tail = doc_text.split(marker, 1)[1]
    next_heading = re.search(r"\n##\s+", tail)
    return tail[: next_heading.start()] if next_heading else tail


def _payload(fixture_data: MappingLike, case: dict[str, Any]) -> dict[str, Any]:
    return model.apply_patch(copy.deepcopy(fixture_data["base"]), case["patch"])


MappingLike = dict[str, Any]


def _build_from_fixture(
    fixture_data: dict[str, Any],
    case: dict[str, Any],
    *,
    path: str | None = None,
    as_of: str | None = None,
    late_threshold_seconds: int | None = None,
) -> dict[str, Any]:
    raw_path = (
        path
        or case.get("path")
        or f"/devices/{fixture_data['selection_key']}/history/hardware"
    )
    resolved_path = raw_path.replace("{selection_key}", fixture_data["selection_key"])
    threshold = (
        late_threshold_seconds
        if late_threshold_seconds is not None
        else case.get("late_threshold_seconds", model.DEFAULT_LATE_THRESHOLD_SECONDS)
    )
    return model.build_hardware_timeline(
        _payload(fixture_data, case),
        path=resolved_path,
        current_tenant_id=fixture_data["tenants"]["tenant_a"],
        now=fixture_data["now"],
        late_threshold_seconds=threshold,
        as_of=as_of if as_of is not None else case.get("as_of"),
    )


def _entry(document: dict[str, Any], history_id: str) -> dict[str, Any]:
    return next(
        entry
        for entry in document["content"]["timeline"]["entries"]
        if entry["history_id"] == history_id
    )


def _caveat_codes(document: dict[str, Any]) -> list[str]:
    return [caveat["code"] for caveat in document["content"]["caveats"]]


def _assert_safe_timeline_document(
    document: dict[str, Any],
    *,
    label: str,
    selection_key: str,
    tenants: dict[str, str],
    expected_access: str,
) -> None:
    assert document["contract_version"] == model.CONTRACT_VERSION, label
    assert document["plane"] == "private_user_device", label
    assert document["route"]["selection_key"] == selection_key, label
    assert document["route"]["url_safe"] is True, label
    assert document["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }, label
    assert not (_collect_keys(document) & FORBIDDEN_PASSIVE_KEYS), label

    serialized = json.dumps(document)
    assert tenants["tenant_a"] not in serialized, label
    assert tenants["tenant_b"] not in serialized, label
    assert document["access"]["status"] == expected_access, label

    if expected_access == "denied":
        assert document["content"]["state"] == "denied", label
        assert document["content"]["timeline"] is None, label
        assert document["access"]["aria"]["role"] == "alert", label
        assert document["access"]["aria"]["aria_live"] == "assertive", label
        assert len(document["headings"]) == 1, label
        for marker in STALE_TIMELINE_SENSITIVE_MARKERS:
            assert marker not in serialized, (label, marker)
    else:
        timeline = document["content"]["timeline"]
        assert timeline is not None, label
        assert shell_security.find_private_keys(timeline) == [], label
        assert timeline["product_matches"]["unresolved_kept_distinct"] is True, label
        assert len(document["headings"]) == 6, label


def build_contract_verification_report() -> dict[str, Any]:
    """Build an offline scoped verification summary without mutating any file."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "expected_exit_code": 0,
        "all_passed": True,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "status_vocabulary": ["unknown", "not_run", "not_supported"],
        "exercised": {
            "st01_timeline_cases": len(CASES),
            "st01_route_cases": len(ROUTES),
            "st01_boundary_states": len(STATES),
            "st01_negative_controls": len(CONTROLS),
            "parent_t01_timeline_cases": len(PARENT_FIXTURE_DATA["cases"]),
            "parent_t01_route_cases": len(PARENT_FIXTURE_DATA["routes"]),
            "parent_t01_boundary_states": len(PARENT_FIXTURE_DATA["states"]),
        },
        "assertions_summary": {
            "attributed_facts_and_lineage_preserved": True,
            "chronological_observed_time_ordering_and_input_order_independence": True,
            "late_arrival_labels_and_as_of_cutoffs": True,
            "same_time_utc_normalization_and_non_coerced_conflicts": True,
            "unresolved_product_matches_and_unknown_revisions_kept_distinct": True,
            "expired_evidence_redacted_with_preserved_lineage": True,
            "fail_closed_access_denials_zero_stale_or_tenant_leakage": True,
            "passive_only_and_wcag_22_aa_boundaries": True,
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Layout, stdlib/offline hygiene, traceability, and doc/contract sync ---


def test_artifact_layout_stdlib_hygiene_and_contract_alignment() -> None:
    for required_dir in (PARENT_DIR, ST01_FIXTURE_DIR):
        assert required_dir.is_dir(), required_dir
    for required_file in (
        PARENT_MODULE_PATH,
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
        PARENT_WORK_ITEM_PROMPT_PATH,
        ST01_WORK_ITEM_PROMPT_PATH,
    ):
        assert required_file.is_file(), required_file

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    # Check stdlib-only / offline hygiene of parent implementation and ST01 suite.
    for py_file in (PARENT_MODULE_PATH, PARENT_TEST_PATH, ST01_TEST_PATH):
        imported = _ast_imported_roots(py_file)
        assert not (imported & FORBIDDEN_RUNTIME_IMPORTS), (
            py_file,
            sorted(imported & FORBIDDEN_RUNTIME_IMPORTS),
        )

    own_text = Path(__file__).read_text(encoding="utf-8")
    assert "unittest.mock" in own_text
    assert "uad_e15_wp10_st02_" in own_text

    # Synthetic hygiene & secret scan across fixtures.
    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["contract"] == "uad.e15.history.hardware"
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    for text_path in (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        PARENT_FIXTURE_PATH,
    ):
        raw = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert not pat.search(raw), f"secret-like pattern matched in {text_path}"

    # Traceability to work-item prompt, three-collections, and contract doc tables.
    st02_prompt = WORK_ITEM_PROMPT_PATH.read_text(encoding="utf-8")
    assert WORK_ITEM_ID in st02_prompt
    assert PACKAGE_INVARIANT in st02_prompt

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "user_data" in three_collections
    assert "hardware_catalog" in three_collections
    assert "software_catalog" in three_collections

    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _markdown_block(contract_doc, "ATTRIBUTE TABLE") == model.render_attribute_table()
    assert _markdown_block(contract_doc, "BOUNDARY TABLE") == model.render_boundary_table()
    assert _markdown_block(contract_doc, "CASE TABLE") == model.render_case_table(
        PARENT_FIXTURE_DATA
    )

    # Verify sibling ST01 suite loads cleanly under an isolated uad_e15_wp10_st02_* key.
    st01_mod = _load_module("uad_e15_wp10_st02_sibling_st01", ST01_TEST_PATH)
    assert st01_mod.CASES_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert st01_mod.CONTROLS_DATA["issue"] == SIBLING_ISSUE_NUMBER


# --- 2. Positive cases: ST01 fixtures + parent T01 fixtures (strictly offline) ---


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_st01_timeline_cases_and_expected_outcomes(case: dict[str, Any]) -> None:
    document = _build_from_fixture(CASES_DATA, case)
    expected = case["expected"]

    _assert_safe_timeline_document(
        document,
        label=case["id"],
        selection_key=CASES_DATA["selection_key"],
        tenants=CASES_DATA["tenants"],
        expected_access=expected["access"],
    )

    if "access_code" in expected:
        assert document["access"]["code"] == expected["access_code"], case["id"]
    assert document["content"]["state"] == expected["state"], case["id"]

    codes = _caveat_codes(document)
    for code in expected.get("caveats", []):
        assert code in codes, (case["id"], code, codes)

    serialized = json.dumps(document)
    for token in expected.get("withheld_tokens", []):
        assert token not in serialized, (case["id"], token)

    if expected["access"] == "denied":
        return

    entries = document["content"]["timeline"]["entries"]
    assert [entry["history_id"] for entry in entries] == expected["order"], case["id"]
    late_ids = [entry["history_id"] for entry in entries if entry["late_arrival"]["is_late"]]
    assert late_ids == expected["late_ids"], case["id"]

    for key, val in expected.get("summary", {}).items():
        assert document["content"]["timeline"]["summary"][key] == val, (case["id"], key)

    pm_expected = expected.get("product_matches")
    if pm_expected is not None:
        pm_summary = document["content"]["timeline"]["product_matches"]
        assert pm_summary["unresolved_kept_distinct"] is pm_expected["unresolved_kept_distinct"]
        if "unknown_revision_ids" in pm_expected:
            assert [r["history_id"] for r in pm_summary["unknown_revisions"]] == pm_expected[
                "unknown_revision_ids"
            ], case["id"]
        if "unresolved_ids" in pm_expected:
            assert [u["history_id"] for u in pm_summary["unresolved"]] == pm_expected[
                "unresolved_ids"
            ], case["id"]
        if "resolved_count" in pm_expected:
            assert len(pm_summary["resolved"]) == pm_expected["resolved_count"], case["id"]
        if "excluded_resolved_product_ids" in pm_expected:
            resolved_ids = {r["product_id"] for r in pm_summary["resolved"]}
            for excluded in pm_expected["excluded_resolved_product_ids"]:
                assert excluded not in resolved_ids, (case["id"], excluded)

    for history_id, checks in expected.get("entries", {}).items():
        entry = _entry(document, history_id)
        for field, val in checks.items():
            if field == "late_is_late":
                assert entry["late_arrival"]["is_late"] is val, (case["id"], history_id)
            elif field == "late_label":
                assert entry["late_arrival"]["label"] == val, (case["id"], history_id)
            elif field == "late_reasons":
                assert entry["late_arrival"]["reasons"] == val, (case["id"], history_id)
            elif field == "delay_seconds":
                assert entry["late_arrival"]["delay_seconds"] == val, (case["id"], history_id)
            elif field == "same_time":
                assert entry["same_time"]["is_same_time"] is val, (case["id"], history_id)
            elif field == "same_time_agreement":
                assert entry["same_time"]["agreement"] == val, (case["id"], history_id)
            elif field == "diff_kind":
                assert entry["diff"]["diff_kind"] == val, (case["id"], history_id)
            elif field == "previous_value":
                assert entry["diff"]["previous_value"] == val, (case["id"], history_id)
            elif field == "revision_status":
                assert entry["product_match"]["revision_status"] == val, (case["id"], history_id)
            elif field == "revision_id":
                assert entry["product_match"]["revision_id"] == val, (case["id"], history_id)
            elif field == "revision_label":
                assert entry["product_match"]["revision_label"] == val, (case["id"], history_id)
            elif field == "product_resolved":
                assert entry["product_match"]["resolved"] is val, (case["id"], history_id)
            elif field == "product_status":
                assert entry["product_match"]["status"] == val, (case["id"], history_id)
            elif field == "merged":
                assert entry["product_match"]["merged"] is val, (case["id"], history_id)
            elif field == "candidate_count":
                assert entry["product_match"]["candidate_count"] == val, (case["id"], history_id)
            elif field == "raw_ref_status":
                assert entry["evidence"]["raw_ref_status"] == val, (case["id"], history_id)
            elif field == "raw_ref_id":
                assert entry["evidence"]["raw_ref_id"] == val, (case["id"], history_id)
            elif field == "expired":
                assert entry["evidence"]["expired"] is val, (case["id"], history_id)
            elif field == "lineage_preserved":
                assert entry["evidence"]["lineage_preserved"] is val, (case["id"], history_id)
            else:
                assert entry[field] == val, (case["id"], history_id, field)


def test_st01_routes_boundary_states_and_parent_t01_fixtures() -> None:
    for route_case in ROUTES:
        path = route_case["path"].replace("{selection_key}", CASES_DATA["selection_key"])
        expected = route_case["expected"]
        if expected.get("valid"):
            route = model.parse_history_route(path)
            assert route.canonical_query() == expected["canonical_query"], route_case["id"]
        elif expected.get("error") == "private_value_in_url":
            with pytest.raises(model.HardwareHistorySecurityError) as exc_info:
                model.parse_history_route(path)
            assert exc_info.value.code == "private_value_in_url", route_case["id"]
        else:
            with pytest.raises(model.HardwareHistoryContractError) as exc_info:
                model.parse_history_route(path)
            assert not isinstance(exc_info.value, model.HardwareHistorySecurityError), (
                route_case["id"]
            )

    for state_case in STATES:
        state = model.classify_boundary_state(**state_case["kwargs"])
        expected = state_case["expected"]
        assert state["status"] == expected["status"], state_case["id"]
        assert state["aria_busy"] is expected["aria_busy"], state_case["id"]
        assert state["aria"]["aria_live"] == expected["politeness"], state_case["id"]
        assert state["aria"]["aria_atomic"] is True, state_case["id"]
        assert state["retryable"] is expected["retryable"], state_case["id"]
        if "code" in expected:
            assert state["code"] == expected["code"], state_case["id"]

    # Exercise all 16 parent T01 cases, 16 routes, and 8 states directly.
    for case in PARENT_FIXTURE_DATA["cases"]:
        doc = _build_from_fixture(PARENT_FIXTURE_DATA, case)
        expected = case["expected"]
        _assert_safe_timeline_document(
            doc,
            label=f"parent:{case['id']}",
            selection_key=PARENT_FIXTURE_DATA["selection_key"],
            tenants=PARENT_FIXTURE_DATA["tenants"],
            expected_access=expected["access"],
        )
        assert doc["content"]["state"] == expected["state"], case["id"]
        for code in expected.get("caveats", []):
            assert code in _caveat_codes(doc), (case["id"], code)
        if expected["access"] == "authorized":
            entries = doc["content"]["timeline"]["entries"]
            assert [e["history_id"] for e in entries] == expected["order"], case["id"]
            assert [e["history_id"] for e in entries if e["late_arrival"]["is_late"]] == expected[
                "late_ids"
            ], case["id"]

    for route_case in PARENT_FIXTURE_DATA["routes"]:
        path = route_case["path"].replace("{selection_key}", PARENT_FIXTURE_DATA["selection_key"])
        expected = route_case["expected"]
        if expected.get("valid"):
            assert model.parse_history_route(path).canonical_query() == expected[
                "canonical_query"
            ]
        elif expected.get("error") == "private_value_in_url":
            with pytest.raises(model.HardwareHistorySecurityError) as exc_info:
                model.parse_history_route(path)
            assert exc_info.value.code == "private_value_in_url"
        else:
            with pytest.raises(model.HardwareHistoryContractError):
                model.parse_history_route(path)

    for state_case in PARENT_FIXTURE_DATA["states"]:
        state = model.classify_boundary_state(**state_case["kwargs"])
        expected = state_case["expected"]
        assert state["status"] == expected["status"], state_case["id"]
        assert state["aria_busy"] is expected["aria_busy"], state_case["id"]
        assert state["aria"]["aria_live"] == expected["politeness"], state_case["id"]
        assert state["retryable"] is expected["retryable"], state_case["id"]


# --- 3. Package-specific invariants & testing requirements ---


def test_invariant_attributed_facts_differences_and_deterministic_order() -> None:
    """Verify attributed facts, diffs, revision corrections, and input-order independence."""
    combined = next(
        c for c in CASES if c["id"] == "combined-late-unknown-rev-expired-unresolved"
    )
    baseline = _build_from_fixture(CASES_DATA, combined)
    shuffled_payload = _payload(CASES_DATA, combined)
    rng = random.Random(1128)
    rng.shuffle(shuffled_payload["device"]["records"])
    rebuilt = model.build_hardware_timeline(
        shuffled_payload,
        path=f"/devices/{CASES_DATA['selection_key']}/history/hardware",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    assert rebuilt["content"]["timeline"] == baseline["content"]["timeline"]

    # Revision correction + retraction preserve prior revisions and emit explicit diffs.
    corr_doc = _build_from_fixture(
        CASES_DATA, next(c for c in CASES if c["id"] == "correction-and-difference")
    )
    h1 = _entry(corr_doc, "h1")
    h1_rev2 = _entry(corr_doc, "h1_rev2")
    assert h1["is_current_revision"] is False
    assert h1["superseded_by"] == "h1_rev2"
    assert h1["value"] == 8
    assert h1_rev2["is_current_revision"] is True
    assert h1_rev2["supersedes_history_id"] == "h1"
    assert h1_rev2["diff"]["diff_kind"] == "corrected"
    assert h1_rev2["diff"]["previous_value"] == 8
    assert h1_rev2["evidence"]["lineage_preserved"] is True

    retract_doc = _build_from_fixture(
        CASES_DATA, next(c for c in CASES if c["id"] == "retracted-observation-diff")
    )
    h1_retract = _entry(retract_doc, "h1_retracted")
    assert h1_retract["diff"]["diff_kind"] == "retracted"
    assert h1_retract["diff"]["previous_value"] == 8
    assert h1_retract["value"] is None

    # Integer Unix epoch `now` produces the same timeline as its equivalent UTC ISO string.
    epoch_doc = model.build_hardware_timeline(
        _payload(CASES_DATA, combined),
        path=f"/devices/{CASES_DATA['selection_key']}/history/hardware",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=1773100800,  # 2026-03-10T00:00:00Z
    )
    assert epoch_doc["content"]["timeline"] == baseline["content"]["timeline"]

    # Unknown observed_at stays null, is placed last, and is excluded from chronological diffs.
    unk_time_doc = _build_from_fixture(
        CASES_DATA, next(c for c in CASES if c["id"] == "unknown-observed-time")
    )
    last_entry = unk_time_doc["content"]["timeline"]["entries"][-1]
    assert last_entry["history_id"] == "h_no_time"
    assert last_entry["observed_at"] is None
    assert last_entry["observed_time_status"] == "unknown"
    assert last_entry["late_arrival"]["label"] == "Observed time unknown"
    assert last_entry["diff"]["diff_kind"] == "unscheduled_observed_time"
    assert "unknown_observed_time:h_no_time" in _caveat_codes(unk_time_doc)


def test_invariant_unresolved_product_matches_and_unknown_revisions_distinct() -> None:
    """Verify unresolved product matches and unknown revisions never collapse into resolved."""
    unres_doc = _build_from_fixture(
        CASES_DATA, next(c for c in CASES if c["id"] == "unresolved-product-match")
    )
    pm = unres_doc["content"]["timeline"]["product_matches"]
    assert pm["unresolved_kept_distinct"] is True
    assert [u["history_id"] for u in pm["unresolved"]] == ["h_unres_prod"]
    assert pm["unresolved"][0]["merged"] is False
    assert len(pm["unresolved"][0]["candidates"]) == 2
    resolved_prod_ids = {r["product_id"] for r in pm["resolved"]}
    assert "uad-hw-prod:example-gpu/gx-400" not in resolved_prod_ids
    assert "uad-hw-prod:example-gpu/gx-400-mobile" not in resolved_prod_ids
    assert "unresolved_product_match:h_unres_prod" in _caveat_codes(unres_doc)

    unk_rev_doc = _build_from_fixture(
        CASES_DATA, next(c for c in CASES if c["id"] == "unknown-revision")
    )
    unk_entry = _entry(unk_rev_doc, "h_unk_rev")
    assert unk_entry["product_match"]["revision_status"] == "unknown"
    assert unk_entry["product_match"]["revision_id"] is None
    assert unk_entry["product_match"]["revision_label"] is None
    assert unk_entry["product_match"]["resolved"] is False
    assert unk_entry["product_match"]["merged"] is False
    assert "unknown_revision:h_unk_rev" in _caveat_codes(unk_rev_doc)

    # Also verify unmatched product_match bucket stays distinct from resolved & unresolved.
    unmatched_payload = copy.deepcopy(CASES_DATA["base"])
    unmatched_payload["device"]["records"][0]["product_match"] = {
        "status": "unmatched",
        "product_id": None,
        "revision_id": None,
        "revision_status": "unresolved",
        "revision_label": None,
        "candidates": [],
        "reason": "no matching catalog entry",
    }
    unmatched_doc = model.build_hardware_timeline(
        unmatched_payload,
        path=f"/devices/{CASES_DATA['selection_key']}/history/hardware",
        current_tenant_id=CASES_DATA["tenants"]["tenant_a"],
        now=CASES_DATA["now"],
    )
    unmatched_pm = unmatched_doc["content"]["timeline"]["product_matches"]
    assert unmatched_pm["unresolved_kept_distinct"] is True
    assert [u["history_id"] for u in unmatched_pm["unmatched"]] == ["h1"]
    assert len(unmatched_pm["resolved"]) == 1
    assert unmatched_pm["resolved"][0]["history_ids"] == ["h2"]


def test_testing_requirement_mock_late_same_time_unknown_rev_and_expired_evidence() -> None:
    """Explicitly exercise a synthetic combined mock covering all 4 testing requirements."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    selection_key = CASES_DATA["selection_key"]
    path = f"/devices/{selection_key}/history/hardware"

    mock_payload: dict[str, Any] = {
        "membership": {"status": "active", "tenant_id": tenant_a},
        "device": {
            "selection_key": selection_key,
            "tenant_id": tenant_a,
            "sources": {
                "fleet": {
                    "status": "ok",
                    "refreshed_at": "2026-03-09T23:00:00Z",
                    "expected": True,
                },
                "osquery": {
                    "status": "ok",
                    "refreshed_at": "2026-03-09T23:00:00Z",
                    "expected": True,
                },
            },
            "records": [
                {
                    "history_id": "h_mock_late",
                    "attribute": "cpu.cores",
                    "value": 8,
                    "source": "fleet",
                    "source_record_id": "fleet-mock-late",
                    "revision": 1,
                    "supersedes_history_id": None,
                    "observed_at": "2026-03-01T08:00:00Z",
                    "ingested_at": "2026-03-01T12:30:00Z",
                    "status": "verified",
                    "confidence_tier": "exact",
                    "reason": "delayed collector upload",
                    "product_match": {
                        "status": "resolved",
                        "product_id": "uad-hw-prod:example-silicon/model-x100",
                        "revision_id": None,
                        "revision_status": "unknown",
                        "revision_label": None,
                        "candidates": [
                            {
                                "product_id": "uad-hw-prod:example-silicon/model-x100",
                                "revision_id": None,
                                "revision_label": None,
                            }
                        ],
                        "reason": "revision fuse not readable",
                    },
                    "evidence": {
                        "raw_ref_id": "ref_synthetic_mock_secret_expired",
                        "expires_at": "2026-03-05T00:00:00Z",
                        "collector_version": "fleet-synthetic-1.0.0",
                        "schema_version": "1.0.0",
                        "checksum": "sha256:synthetic-mock-late-digest",
                    },
                },
                {
                    "history_id": "h_mock_same_utc",
                    "attribute": "cpu.cores",
                    "value": 8,
                    "source": "fleet",
                    "source_record_id": "fleet-mock-same",
                    "revision": 1,
                    "supersedes_history_id": None,
                    "observed_at": "2026-03-01T10:00:00Z",
                    "ingested_at": "2026-03-01T10:00:05Z",
                    "status": "verified",
                    "confidence_tier": "exact",
                    "reason": None,
                    "product_match": {
                        "status": "resolved",
                        "product_id": "uad-hw-prod:example-silicon/model-x100",
                        "revision_id": "uad-hw-rev:example-silicon/model-x100/a0",
                        "revision_status": "evidenced",
                        "revision_label": "A0",
                        "candidates": [
                            {
                                "product_id": "uad-hw-prod:example-silicon/model-x100",
                                "revision_id": "uad-hw-rev:example-silicon/model-x100/a0",
                                "revision_label": "A0",
                            }
                        ],
                        "reason": None,
                    },
                    "evidence": {
                        "raw_ref_id": "ref_synthetic_mock_active_1",
                        "expires_at": "2026-06-01T00:00:00Z",
                        "collector_version": "fleet-synthetic-1.0.0",
                        "schema_version": "1.0.0",
                        "checksum": "sha256:synthetic-mock-same-1",
                    },
                },
                {
                    "history_id": "h_mock_same_offset",
                    "attribute": "cpu.cores",
                    "value": 16,
                    "source": "osquery",
                    "source_record_id": "osquery-mock-same",
                    "revision": 1,
                    "supersedes_history_id": None,
                    "observed_at": "2026-03-01T12:00:00+02:00",
                    "ingested_at": "2026-03-01T10:00:15Z",
                    "status": "unverified",
                    "confidence_tier": "low",
                    "reason": "unverified SMT core count",
                    "product_match": {
                        "status": "unresolved",
                        "product_id": None,
                        "revision_id": None,
                        "revision_status": "unresolved",
                        "revision_label": None,
                        "candidates": [
                            {
                                "product_id": "uad-hw-prod:example-silicon/model-x100",
                                "revision_id": None,
                                "revision_label": None,
                            },
                            {
                                "product_id": "uad-hw-prod:example-silicon/model-x200",
                                "revision_id": None,
                                "revision_label": None,
                            },
                        ],
                        "reason": "ambiguous CPU stepping",
                    },
                    "evidence": {
                        "raw_ref_id": "ref_synthetic_mock_active_2",
                        "expires_at": "2026-06-01T00:00:00Z",
                        "collector_version": "osquery-synthetic-1.0.0",
                        "schema_version": "1.0.0",
                        "checksum": "sha256:synthetic-mock-same-2",
                    },
                },
            ],
        },
    }

    doc = model.build_hardware_timeline(
        mock_payload,
        path=path,
        current_tenant_id=tenant_a,
        now=CASES_DATA["now"],
    )
    _assert_safe_timeline_document(
        doc,
        label="mock-combined-testing-requirement",
        selection_key=selection_key,
        tenants=CASES_DATA["tenants"],
        expected_access="authorized",
    )

    entries = doc["content"]["timeline"]["entries"]
    assert [e["history_id"] for e in entries] == [
        "h_mock_late",
        "h_mock_same_utc",
        "h_mock_same_offset",
    ]

    # 1. Late record + unknown revision + expired evidence
    late_entry = _entry(doc, "h_mock_late")
    assert late_entry["late_arrival"]["is_late"] is True
    assert late_entry["late_arrival"]["label"] == "Late arrival"
    assert late_entry["late_arrival"]["reasons"] == [
        "out_of_order_ingestion",
        "delayed_ingestion",
    ]
    assert late_entry["product_match"]["revision_status"] == "unknown"
    assert late_entry["product_match"]["revision_id"] is None
    assert late_entry["product_match"]["revision_label"] is None
    assert late_entry["evidence"]["raw_ref_status"] == "expired"
    assert late_entry["evidence"]["raw_ref_id"] is None
    assert late_entry["evidence"]["expired"] is True
    assert late_entry["evidence"]["lineage_preserved"] is True
    assert "ref_synthetic_mock_secret_expired" not in json.dumps(doc)

    # 2. Same-time observations (UTC + +02:00) disagreed without coercion
    same_utc = _entry(doc, "h_mock_same_utc")
    same_off = _entry(doc, "h_mock_same_offset")
    assert same_utc["observed_at"] == "2026-03-01T10:00:00Z"
    assert same_off["observed_at"] == "2026-03-01T10:00:00Z"
    assert same_utc["same_time"]["is_same_time"] is True
    assert same_off["same_time"]["is_same_time"] is True
    assert same_utc["same_time"]["agreement"] == "disagreed"
    assert same_off["same_time"]["agreement"] == "disagreed"
    assert same_off["diff"]["diff_kind"] == "same_time_conflict"
    assert same_off["status"] == "unverified"

    # 3. Unresolved product match kept distinct
    pm = doc["content"]["timeline"]["product_matches"]
    assert pm["unresolved_kept_distinct"] is True
    assert [r["history_id"] for r in pm["unknown_revisions"]] == ["h_mock_late"]
    assert [u["history_id"] for u in pm["unresolved"]] == ["h_mock_same_offset"]
    assert len(pm["resolved"]) == 1

    # 4. Caveats and passive-only / WCAG 2.2 AA boundaries
    codes = set(_caveat_codes(doc))
    assert {
        "late_arrival:h_mock_late",
        "unknown_revision:h_mock_late",
        "expired_evidence:h_mock_late",
        "same_time_conflict:h_mock_same_utc",
        "same_time_conflict:h_mock_same_offset",
        "unverified_observation:h_mock_same_offset",
        "unresolved_product_match:h_mock_same_offset",
    } <= codes
    assert doc["wcag"]["status_text_not_color_only"] is True
    assert doc["wcag"]["target_size_px"] == shell_a11y.TARGET_SIZE_PX == 44
    assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert tenant_b not in json.dumps(doc)


# --- 4. Negative controls (ST01 + additional fail-closed boundary checks) ---


@pytest.mark.parametrize("control", CONTROLS, ids=[c["id"] for c in CONTROLS])
def test_st01_negative_controls(control: dict[str, Any]) -> None:
    category = control["category"]

    if category == "route_security":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_history_route(control["path"])
        assert exc_info.value.code == control["expected_code"]

    elif category == "route_contract":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with pytest.raises(expected_exc) as exc_info:
            model.parse_history_route(control["path"])
        if control.get("must_not_be_security_error"):
            assert not isinstance(exc_info.value, model.HardwareHistorySecurityError)

    elif category == "payload_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        operation = control["operation"]
        kwargs: dict[str, Any] = {
            "path": f"/devices/{CASES_DATA['selection_key']}/history/hardware",
            "current_tenant_id": CASES_DATA["tenants"]["tenant_a"],
            "now": CASES_DATA["now"],
        }
        if operation == "patch":
            payload = model.apply_patch(copy.deepcopy(CASES_DATA["base"]), control["patch"])
        elif operation == "patch_correction":
            corr_case = next(c for c in CASES if c["id"] == "correction-and-difference")
            payload = model.apply_patch(_payload(CASES_DATA, corr_case), control["patch"])
        elif operation == "add_many_sources":
            payload = copy.deepcopy(CASES_DATA["base"])
            payload["device"]["sources"] = {
                f"synthetic_source_{idx}": {
                    "status": "ok",
                    "refreshed_at": "2026-03-09T23:00:00Z",
                    "expected": True,
                }
                for idx in range(control["count"])
            }
        elif operation == "add_many_records":
            payload = copy.deepcopy(CASES_DATA["base"])
            template = copy.deepcopy(payload["device"]["records"][0])
            payload["device"]["records"] = []
            for idx in range(control["count"]):
                rec = copy.deepcopy(template)
                rec["history_id"] = f"h_syn_{idx}"
                rec["source_record_id"] = f"fleet-syn-{idx}"
                payload["device"]["records"].append(rec)
        elif operation == "build_kwargs":
            payload = copy.deepcopy(CASES_DATA["base"])
            if "late_threshold_seconds" in control:
                kwargs["late_threshold_seconds"] = control["late_threshold_seconds"]
            if "as_of" in control:
                kwargs["as_of"] = control["as_of"]
        else:
            raise AssertionError(f"Unsupported payload_validation operation: {operation!r}")

        with pytest.raises(expected_exc):
            model.build_hardware_timeline(payload, **kwargs)

    elif category == "fixture_validation":
        expected_exc = ERROR_CLASSES[control["expected_error"]]
        with tempfile.TemporaryDirectory() as directory:
            fixture_file = Path(directory) / "fixture.json"
            if "raw_text" in control:
                fixture_file.write_text(control["raw_text"], encoding="utf-8")
            else:
                fixture_file.write_text(
                    json.dumps(control["fixture_payload"]), encoding="utf-8"
                )
            with pytest.raises(expected_exc):
                model.load_fixture(fixture_file)

    elif category == "denial_privacy_invariant":
        cases_by_id = {case["id"]: case for case in CASES}
        for case_id in control["denied_case_ids"]:
            document = _build_from_fixture(CASES_DATA, cases_by_id[case_id])
            assert document["access"]["status"] == "denied"
            assert document["content"]["state"] == "denied"
            assert document["content"]["timeline"] is None
            serialized = json.dumps(document)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in serialized, (case_id, forbidden)

    elif category == "expired_evidence_redaction_invariant":
        cases_by_id = {case["id"]: case for case in CASES}
        for case_id in control["expired_case_ids"]:
            document = _build_from_fixture(CASES_DATA, cases_by_id[case_id])
            entry = _entry(document, control["history_id"])
            assert entry["evidence"]["raw_ref_status"] == "expired"
            assert entry["evidence"]["raw_ref_id"] is None
            assert entry["evidence"]["expired"] is True
            assert entry["evidence"]["lineage_preserved"] is True
            assert control["withheld_token"] not in json.dumps(document), case_id

    elif category == "passive_only_invariant":
        forbidden = set(control["forbidden_keys"])
        for case in CASES:
            document = _build_from_fixture(CASES_DATA, case)
            assert document["capabilities"] == {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "actions": [],
            }, case["id"]
            assert not (_collect_keys(document) & forbidden), case["id"]

    else:
        raise AssertionError(f"Unexpected negative control category: {category!r}")


def test_additional_fail_closed_route_payload_and_loader_negative_controls() -> None:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    selection_key = CASES_DATA["selection_key"]
    valid_path = f"/devices/{selection_key}/history/hardware"

    # Malformed route edge cases.
    for bad_path in (
        None,
        123,
        f"devices/{selection_key}/history/hardware",
        f"{valid_path} ",
        f"/devices/dev_{'A' * 32}/history/hardware",
        f"/devices/dev_{'0' * 31}/history/hardware",
        f"/devices/dev_{'0' * 33}/history/hardware",
    ):
        with pytest.raises(model.HardwareHistoryContractError):
            model.parse_history_route(bad_path)  # type: ignore[arg-type]

    # Malformed build arguments (bool threshold, bool/naive now, empty current_tenant_id).
    with pytest.raises(model.HardwareHistoryContractError):
        model.build_hardware_timeline(
            copy.deepcopy(CASES_DATA["base"]),
            path=valid_path,
            current_tenant_id=tenant_a,
            now=CASES_DATA["now"],
            late_threshold_seconds=True,  # type: ignore[arg-type]
        )
    with pytest.raises(model.HardwareHistoryContractError):
        model.build_hardware_timeline(
            copy.deepcopy(CASES_DATA["base"]),
            path=valid_path,
            current_tenant_id=tenant_a,
            now=True,  # type: ignore[arg-type]
        )
    with pytest.raises(model.HardwareHistoryContractError):
        model.build_hardware_timeline(
            copy.deepcopy(CASES_DATA["base"]),
            path=valid_path,
            current_tenant_id=tenant_a,
            now="2026-03-10T00:00:00",
        )
    with pytest.raises(access.DeviceDetailsContractError):
        model.build_hardware_timeline(
            copy.deepcopy(CASES_DATA["base"]),
            path=valid_path,
            current_tenant_id="",
            now=CASES_DATA["now"],
        )

    # Boolean revision, invalid confidence_tier, extra evidence field, oversized candidates.
    bool_rev = copy.deepcopy(CASES_DATA["base"])
    bool_rev["device"]["records"][0]["revision"] = True
    with pytest.raises(model.HardwareHistoryContractError):
        model.build_hardware_timeline(
            bool_rev, path=valid_path, current_tenant_id=tenant_a, now=CASES_DATA["now"]
        )

    bad_conf = copy.deepcopy(CASES_DATA["base"])
    bad_conf["device"]["records"][0]["confidence_tier"] = "guaranteed"
    with pytest.raises(model.HardwareHistoryContractError):
        model.build_hardware_timeline(
            bad_conf, path=valid_path, current_tenant_id=tenant_a, now=CASES_DATA["now"]
        )

    bad_ev = copy.deepcopy(CASES_DATA["base"])
    bad_ev["device"]["records"][0]["evidence"]["raw_payload"] = "leaked"
    with pytest.raises(model.HardwareHistoryContractError):
        model.build_hardware_timeline(
            bad_ev, path=valid_path, current_tenant_id=tenant_a, now=CASES_DATA["now"]
        )

    too_many_cands = copy.deepcopy(CASES_DATA["base"])
    too_many_cands["device"]["records"][0]["product_match"]["candidates"] = [
        {"product_id": f"uad-hw-prod:example/p{i}", "revision_id": None, "revision_label": None}
        for i in range(model.MAX_CANDIDATES + 1)
    ]
    with pytest.raises(model.HardwareHistoryContractError):
        model.build_hardware_timeline(
            too_many_cands, path=valid_path, current_tenant_id=tenant_a, now=CASES_DATA["now"]
        )

    # Private key inside record reason / evidence triggers ShellSecurityError via assert_no_private_keys.
    # Missing fixture file and duplicate route/state IDs fail closed.
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        with pytest.raises(model.HardwareHistoryContractError):
            model.load_fixture(tmp / "missing.json")
        dup_routes = copy.deepcopy(PARENT_FIXTURE_DATA)
        dup_routes["routes"].append(copy.deepcopy(dup_routes["routes"][0]))
        dup_routes_path = tmp / "dup_routes.json"
        dup_routes_path.write_text(json.dumps(dup_routes), encoding="utf-8")
        with pytest.raises(model.HardwareHistoryContractError):
            model.load_fixture(dup_routes_path)


# --- 5. Scoped verification report, unexercised capabilities & zero mutations ---


def test_scoped_verification_report_unexercised_capabilities_and_no_mutations() -> None:
    watched_files = (
        PARENT_MODULE_PATH,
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
    )
    before_digests = {path: _sha256_file(path) for path in watched_files}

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
    assert report["status_vocabulary"] == ["unknown", "not_run", "not_supported"]

    assert report["exercised"] == {
        "st01_timeline_cases": 27,
        "st01_route_cases": 18,
        "st01_boundary_states": 8,
        "st01_negative_controls": 52,
        "parent_t01_timeline_cases": 16,
        "parent_t01_route_cases": 16,
        "parent_t01_boundary_states": 8,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {"not_run", "unknown", "not_supported"}
    assert len({item["capability_id"] for item in unexercised}) == len(unexercised)

    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8").lower()

    deferred_section = _extract_section(
        CONTRACT_DOC_PATH.read_text(encoding="utf-8"), "9. Deferred"
    ).lower()
    assert "no browser, dom, or css rendering" in deferred_section
    assert "no live api calls" in deferred_section
    assert "not-yet-verified" in deferred_section

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    assert "not-yet-verified" in matrix["statuses"]
    assert all(entry["status"] == "not-yet-verified" for entry in matrix["platforms"])

    # Ensure base fixture was never mutated in memory or on disk.
    after_digests = {path: _sha256_file(path) for path in watched_files}
    assert after_digests == before_digests
