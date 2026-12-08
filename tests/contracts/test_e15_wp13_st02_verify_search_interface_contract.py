"""Offline stdlib-only contract verification suite for UAD-E15-WP13-T01-ST02 (#1166).

Verifies the E15-13 Accessible Scoped Search Interface contract
(``docs/architecture/contracts/e15-13-search-interface.md``) and parent T01
implementation
(``apps/dashboard/search/interface/e15_wp13_provide_accessible_scoped_search_typed_results_a_model.py``,
#1146) against both the sibling ST01 synthetic fixtures
(``tests/fixtures/uad/e15/search/interface/``, #1165) and the parent T01
synthetic fixtures (``apps/dashboard/search/interface/fixtures.json``).

Package-specific invariant verified:
    Query type selects authorized dataset; delayed results from a prior tenant
    cannot render.

Testing requirements verified:
    Search debounce mock, back button, keyboard selection and tenant change.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or subprocess I/O, synthetic data only. Records command, expected exit
code, assertions, explicit ``unknown`` / ``not_run`` / ``not_supported``
dispositions, and explicit unexercised capabilities without mutating receipts,
fixtures, or docs.
"""

from __future__ import annotations

import ast
import copy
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

WORK_ITEM_ID = "UAD-E15-WP13-T01-ST02"
ISSUE_NUMBER = 1166
PARENT_WORK_ITEM_ID = "UAD-E15-WP13-T01"
PARENT_ISSUE_NUMBER = 1146
SIBLING_WORK_ITEM_ID = "UAD-E15-WP13-T01-ST01"
SIBLING_ISSUE_NUMBER = 1165
WP_ID = "UAD-E15-WP13"
WP_ISSUE_NUMBER = 1130

PACKAGE_INVARIANT = (
    "Query type selects authorized dataset; delayed results from a prior tenant "
    "cannot render."
)

SEARCH_DIR = ROOT / "apps" / "dashboard" / "search" / "interface"
MODEL_MODULE_KEY = "uad_e15_wp13_st02_search_interface_model"
MODEL_PATH = (
    SEARCH_DIR / "e15_wp13_provide_accessible_scoped_search_typed_results_a_model.py"
)
PARENT_FIXTURE_PATH = SEARCH_DIR / "fixtures.json"
PARENT_TESTS_PATH = (
    SEARCH_DIR / "test_e15_wp13_provide_accessible_scoped_search_typed_results_a.py"
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "search" / "interface"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = FIXTURE_DIR / "README.md"
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp13_st01_search_interface.py"
)

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e15-13-search-interface.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP13-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP13-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP13-T01-ST02.md"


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


model = _load_unique_module(MODEL_MODULE_KEY, MODEL_PATH)

from services.api.architecture.contracts import Plane, PrincipalKind  # noqa: E402
from services.api.search.query import search_query  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

CONTRACT_DOC_TEXT: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_TEXT: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ST02_PROMPT_TEXT: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")

ST01_CASES_DATA: dict[str, Any] = model.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(
    ST01_CONTROLS_PATH.read_text(encoding="utf-8")
)
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
PARENT_FIXTURE_DATA: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)

REQUIRED_CASE_GROUPS: tuple[str, ...] = (
    "scope_cases",
    "delayed_tenant_cases",
    "debounce_cases",
    "back_button_cases",
    "keyboard_cases",
    "boundary_cases",
    "url_cases",
)
REQUIRED_ST01_CATEGORIES: frozenset[str] = frozenset(
    {
        "search_debounce_mock",
        "back_button",
        "keyboard_selection",
        "tenant_change",
    }
)
ALLOWED_EXPLICIT_STATES: frozenset[str] = frozenset(
    {"unknown", "not_run", "not_supported"}
)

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
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.error",
        "urllib.request",
        "urllib.robotparser",
    }
)
KEY_MATERIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

EXPECTED_CAPABILITIES: dict[str, Any] = {
    "read_only": True,
    "passive_only": True,
    "compute_opt_in_required": True,
    "raw_export_allowed": False,
    "actions": [],
}

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-BROWSER-DOM-AND-CONTRAST",
        "area": "Live browser DOM/CSS rendering, focus movement, and measured contrast",
        "execution_status": "not_run",
        "detail": (
            "ST02 runs offline in Python stdlib without a browser DOM or CSS engine; "
            "WAI-ARIA 1.2 combobox/listbox roles, aria_activedescendant, target sizes, "
            "and responsive breakpoints are verified on the structural model contract."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-13-search-interface.md",
        "contract_keyword": "No live browser DOM/CSS rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-AND-POSTGRESQL-TRANSPORT",
        "area": "Live HTTP search API calls and PostgreSQL three-collections queries",
        "execution_status": "not_run",
        "detail": (
            "Mock search transport executes offline against the in-memory synthetic "
            "SearchIndex from E13-12 without live network sockets or PostgreSQL."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-13-search-interface.md",
        "contract_keyword": "No live API network calls",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "Nested tests/contracts/uad/e15/search/interface/ deliverable layout",
        "execution_status": "not_supported",
        "detail": (
            "Delivered as standalone file "
            "tests/contracts/test_e15_wp13_st02_verify_search_interface_contract.py "
            "with zero __init__.py files added under tests/contracts/."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-13-search-interface.md",
        "contract_keyword": "tests/contracts/uad/e15/search/interface/",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN",
        "area": "Active device control, raw export, or compute-participation opt-in",
        "execution_status": "not_supported",
        "detail": (
            "Scoped search operates strictly read-only and passive-only "
            "(passive_discovery_only: true, operational_approval_granted: false); "
            "compute participation requires a separate opt-in outside this interface."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "User Data Collection",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-VERIFICATION",
        "area": "Cross-platform runtime verification in project/platform-matrix.yaml",
        "execution_status": "unknown",
        "detail": (
            "Platform support matrix remains not-yet-verified until full end-to-end "
            "and browser integration runs execute outside this offline suite."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-13-search-interface.md",
        "contract_keyword": "not-yet-verified",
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


def _index(fixture: dict[str, Any]) -> search_query.SearchIndex:
    return search_query.SearchIndex(
        fixture["catalog_records"], fixture["inventory_records"]
    )


def _execute_dispatched(
    fixture: dict[str, Any],
    index: search_query.SearchIndex,
    dispatched: dict[str, Any],
    *,
    request_id: str = "11111111-1111-4111-8111-111111111111",
) -> dict[str, Any]:
    """Execute one dispatched search request offline against the synthetic SearchIndex."""
    auth = model.ScopeAuthorization(
        allowed=True,
        scope=dispatched["scope"],
        plane=Plane(dispatched["plane"]),
        collections=tuple(dispatched["collections"]),
        authorized_types=tuple(dispatched["authorized_types"]),
        excluded_types=(),
        request_tenant_id=dispatched["request_tenant_id"],
        denial_code=None,
        denial_reason=None,
        aria={},
    )
    outcome = model.execute_scoped_search(
        index,
        auth=auth,
        query=dispatched["query"],
        limit=dispatched["limit"],
        request_id=request_id,
        metadata_by_id=fixture["metadata_by_id"],
    )
    return {
        "request_seq": dispatched["request_seq"],
        "tenant_epoch": dispatched["tenant_epoch"],
        "request_tenant_id": dispatched["request_tenant_id"],
        "scope": dispatched["scope"],
        **outcome,
    }


def _new_session(
    fixture: dict[str, Any],
    *,
    tenant_key: str = "tenant_a",
    membership_key: str | None = "__default__",
    principal_kind: PrincipalKind = PrincipalKind.INTERACTIVE_USER,
    scopes: list[str] | frozenset[str] | set[str] | None = None,
    initial_scope: str = "catalog",
    debounce_ms: int = model.DEFAULT_DEBOUNCE_MS,
) -> Any:
    if membership_key == "__default__":
        resolved_mkey = (
            f"{tenant_key}_active"
            if f"{tenant_key}_active" in fixture["memberships"]
            else tenant_key
        )
        membership = fixture["memberships"][resolved_mkey]
    elif membership_key is None:
        membership = None
    else:
        membership = fixture["memberships"][membership_key]

    if scopes is not None:
        effective_scopes = frozenset(scopes)
    elif membership is not None:
        effective_scopes = frozenset(membership.get("scopes", ()))
    else:
        effective_scopes = frozenset({"tenant:read", "catalog:read"})

    return model.SearchInterfaceSession(
        tenant_id=fixture["tenants"][tenant_key],
        membership=membership,
        principal_kind=principal_kind,
        scopes=effective_scopes,
        initial_scope=initial_scope,
        debounce_ms=debounce_ms,
        tenant_directory={
            fixture["tenants"]["tenant_a"]: {
                "membership": fixture["memberships"]["tenant_a_active"],
                "scopes": ["tenant:read", "catalog:read"],
                "principal_kind": PrincipalKind.INTERACTIVE_USER,
            },
            fixture["tenants"]["tenant_b"]: {
                "membership": fixture["memberships"]["tenant_b_active"],
                "scopes": ["tenant:read", "catalog:read"],
                "principal_kind": PrincipalKind.INTERACTIVE_USER,
            },
            fixture["tenants"]["tenant_revoked"]: {
                "membership": fixture["memberships"]["tenant_revoked"],
                "scopes": ["tenant:read", "catalog:read"],
                "principal_kind": PrincipalKind.INTERACTIVE_USER,
            },
            fixture["tenants"]["tenant_expired"]: {
                "membership": fixture["memberships"]["tenant_expired"],
                "scopes": ["tenant:read", "catalog:read"],
                "principal_kind": PrincipalKind.INTERACTIVE_USER,
            },
        },
    )


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _assert_document_privacy_and_passive(
    doc: dict[str, Any],
    *,
    forbidden_substrings: tuple[str, ...] = (),
    label: str = "document",
) -> None:
    assert doc["contract_version"] == model.CONTRACT_VERSION, label
    assert doc["route"]["url_safe"] is True, label
    assert doc["capabilities"] == EXPECTED_CAPABILITIES, label
    shell_security.assert_no_private_keys(doc["content"], f"{label}.content")
    for item in doc["content"]["results"]:
        assert item["raw_returned"] is False, label
        assert item["type_label"] and item["type_icon"] and item["plane_badge"], label
        assert item["verification_state"] in {"verified", "unverified", "unknown"}, label
        assert item["unverified"] is (item["verification_state"] != "verified"), label
    if forbidden_substrings:
        serialized = json.dumps(doc)
        for token in forbidden_substrings:
            assert token not in serialized, f"{label}: leaked {token!r}"


# --- 1. Contract doc layout, three-collections alignment & stdlib purity ------


def test_contract_doc_layout_and_three_collections_alignment() -> None:
    for required_dir in (SEARCH_DIR, FIXTURE_DIR):
        assert required_dir.is_dir(), required_dir
    for required_file in (
        MODEL_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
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
    assert not (SEARCH_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for issue_ref in ("#1130", "#1146", "#1165", "#1166"):
        assert issue_ref in CONTRACT_DOC_TEXT, issue_ref

    assert _extract_doc_block(CONTRACT_DOC_TEXT, "SCOPE TABLE") == model.render_scope_table()
    assert (
        _extract_doc_block(CONTRACT_DOC_TEXT, "RESULT TYPE TABLE")
        == model.render_result_type_table()
    )
    assert (
        _extract_doc_block(CONTRACT_DOC_TEXT, "BOUNDARY TABLE")
        == model.render_boundary_table()
    )
    assert (
        _extract_doc_block(CONTRACT_DOC_TEXT, "CASE TABLE")
        == model.render_case_table(PARENT_FIXTURE_DATA)
    )

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_TEXT
        assert schema_name in CONTRACT_DOC_TEXT

    assert "Query type selects authorized dataset" in ST02_PROMPT_TEXT
    assert "delayed results from a prior tenant cannot render" in ST02_PROMPT_TEXT
    assert "def test_scope_cases_select_authorized_dataset" in PARENT_TESTS_SRC
    assert "def test_delayed_prior_tenant_results_cannot_render" in PARENT_TESTS_SRC


def test_search_model_is_stdlib_only_and_offline() -> None:
    assert sys.modules.get(MODEL_MODULE_KEY) is model
    source = MODEL_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=MODEL_PATH.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert (
                    alias.name not in FORBIDDEN_RUNTIME_IMPORTS
                    and top not in FORBIDDEN_RUNTIME_IMPORTS
                    and alias.name not in FORBIDDEN_URLLIB_SUBMODULES
                ), f"{MODEL_PATH.name} imports forbidden module {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert (
                node.module not in FORBIDDEN_RUNTIME_IMPORTS
                and top not in FORBIDDEN_RUNTIME_IMPORTS
                and node.module not in FORBIDDEN_URLLIB_SUBMODULES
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
                assert node.func.attr not in {"urlopen", "create_connection", "popen"}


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
    all_st01_cases = [
        case for group in REQUIRED_CASE_GROUPS for case in ST01_CASES_DATA[group]
    ]
    assert all(case.get("synthetic") is True and case.get("id") for case in all_st01_cases)
    assert all(ctrl.get("synthetic") is True and ctrl.get("control_id") for ctrl in ST01_CONTROLS)
    assert len({ctrl["control_id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)

    assert REQUIRED_ST01_CATEGORIES <= {case["category"] for case in all_st01_cases}
    assert REQUIRED_ST01_CATEGORIES <= {ctrl["category"] for ctrl in ST01_CONTROLS}

    for path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw = path.read_text(encoding="utf-8")
        for pat in KEY_MATERIAL_PATTERNS:
            assert not pat.search(raw), f"Unexpected key material in {path.name}"


# --- 2. Positive contract verification (ST01 & parent T01 fixtures) -----------


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DATA["scope_cases"],
    ids=[c["id"] for c in ST01_CASES_DATA["scope_cases"]],
)
def test_st01_scope_cases_select_authorized_dataset(case: dict[str, Any]) -> None:
    index = _index(ST01_CASES_DATA)
    session = _new_session(
        ST01_CASES_DATA,
        tenant_key=case["tenant_key"],
        membership_key=case["membership_key"],
        principal_kind=PrincipalKind(case["principal_kind"]),
        initial_scope=case["scope"],
    )
    session.on_input(case["query"], now_ms=10)
    doc = session.submit(now_ms=20)
    expected = case["expected"]

    _assert_document_privacy_and_passive(doc, label=case["id"])
    assert doc["access"]["status"] == expected["access"]

    if expected["access"] == "denied":
        assert doc["content"]["state"] == "denied"
        assert doc["boundary"]["code"] == expected["code"]
        assert doc["content"]["results"] == []
        assert doc["content"]["collections_searched"] == []
        assert session.dispatched_requests == []
        return

    if expected["state"] == "error":
        assert doc["content"]["state"] == "error"
        assert doc["content"]["error"]["code"] == expected["code"]
        if "reason" in expected:
            assert doc["content"]["error"]["reason"] == expected["reason"]
        assert session.dispatched_requests == []
        return

    dispatched = session.dispatched_requests[-1]
    if expected.get("request_tenant_id") is None and "request_tenant_key" not in expected:
        assert dispatched["request_tenant_id"] is None
    if "request_tenant_key" in expected:
        assert dispatched["request_tenant_id"] == ST01_CASES_DATA["tenants"][
            expected["request_tenant_key"]
        ]
    assert dispatched["collections"] == expected["collections"]

    settled = session.receive_response(
        _execute_dispatched(ST01_CASES_DATA, index, dispatched), now_ms=50
    )
    _assert_document_privacy_and_passive(settled, label=f"{case['id']}.settled")
    assert settled["content"]["state"] == expected["state"]
    assert settled["content"]["plane"] == expected["plane"]
    assert settled["content"]["collections_searched"] == expected["collections"]
    assert sorted(r["result_type"] for r in settled["content"]["results"]) == sorted(
        expected["result_types"]
    )
    assert settled["content"]["ambiguous"] is expected["ambiguous"]
    for excluded in expected.get("excluded_types", []):
        assert excluded in settled["access"]["excluded_types"]
        assert all(r["result_type"] != excluded for r in settled["content"]["results"])


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DATA["delayed_tenant_cases"],
    ids=[c["id"] for c in ST01_CASES_DATA["delayed_tenant_cases"]],
)
def test_st01_delayed_tenant_cases_prevent_prior_tenant_render(
    case: dict[str, Any],
) -> None:
    index = _index(ST01_CASES_DATA)
    mode = case["mode"]
    expected = case["expected"]

    if mode == "discard_while_idle":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["scope"],
        )
        session.on_input(case["query"], now_ms=100)
        session.submit(now_ms=110)
        delayed_a = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )

        after_swap = session.swap_tenant(
            ST01_CASES_DATA["tenants"][case["target_tenant"]], now_ms=120
        )
        assert after_swap["content"]["state"] == expected["state_after_swap"]
        assert after_swap["session_state"]["tenant_epoch"] == expected["epoch_after_swap"]
        assert (
            after_swap["session_state"]["private_cache_tenants"]
            == expected["private_cache_tenants"]
        )
        assert len(after_swap["content"]["results"]) == expected["results_len"]

        after_delayed = session.receive_response(delayed_a, now_ms=200)
        _assert_document_privacy_and_passive(after_delayed, label=case["id"])
        assert after_delayed["content"]["state"] == expected["state_after_swap"]
        assert len(after_delayed["content"]["results"]) == expected["results_len"]
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert session.discarded_responses[-1]["reason"] == expected["reason"]

    elif mode == "discard_after_new_tenant_ready":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["scope"],
        )
        session.on_input(case["query_a"], now_ms=100)
        session.submit(now_ms=110)
        delayed_a = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )

        session.swap_tenant(
            ST01_CASES_DATA["tenants"][case["target_tenant"]], now_ms=120
        )
        session.on_input(case["query_b"], now_ms=130)
        session.submit(now_ms=140)
        ready_b = session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=150,
        )
        assert ready_b["content"]["state"] == expected["state_after_swap"]
        assert [r["display_name"] for r in ready_b["content"]["results"]] == expected[
            "names_b"
        ]

        after_late = session.receive_response(delayed_a, now_ms=300)
        _assert_document_privacy_and_passive(
            after_late,
            forbidden_substrings=tuple(expected["forbidden_substrings"]),
            label=case["id"],
        )
        assert [r["display_name"] for r in after_late["content"]["results"]] == expected[
            "names_b"
        ]
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]

    elif mode == "swap_with_requery":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["scope"],
        )
        session.on_input(case["query"], now_ms=100)
        session.submit(now_ms=110)
        delayed_a = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )

        swapped = session.swap_tenant(
            ST01_CASES_DATA["tenants"][case["target_tenant"]],
            now_ms=120,
            requery=True,
        )
        assert swapped["session_state"]["tenant_epoch"] == expected["epoch_after_swap"]
        req_b = session.dispatched_requests[-1]
        assert (
            req_b["request_tenant_id"]
            == ST01_CASES_DATA["tenants"][case["target_tenant"]]
        )

        settled = session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, req_b), now_ms=150
        )
        assert settled["content"]["state"] == expected["state_after_requery_settled"]
        assert [r["display_name"] for r in settled["content"]["results"]] == expected[
            "names_b"
        ]

        after_late_a = session.receive_response(delayed_a, now_ms=200)
        _assert_document_privacy_and_passive(
            after_late_a,
            forbidden_substrings=tuple(expected["forbidden_substrings"]),
            label=case["id"],
        )
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]

    elif mode == "swap_to_revoked":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["scope"],
        )
        session.on_input(case["query"], now_ms=100)
        session.submit(now_ms=110)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=120,
        )
        assert session.document()["session_state"]["private_cache_tenants"] == [
            ST01_CASES_DATA["tenants"][case["initial_tenant"]]
        ]

        revoked_doc = session.swap_tenant(
            ST01_CASES_DATA["tenants"][case["target_tenant"]], now_ms=130
        )
        _assert_document_privacy_and_passive(revoked_doc, label=case["id"])
        assert revoked_doc["access"]["status"] == expected["access"]
        assert revoked_doc["content"]["state"] == expected["state"]
        assert revoked_doc["boundary"]["code"] == expected["code"]
        assert revoked_doc["access"]["reason"] == expected["reason"]
        assert (
            revoked_doc["session_state"]["private_cache_tenants"]
            == expected["private_cache_tenants"]
        )
        assert len(revoked_doc["content"]["results"]) == expected["results_len"]

    elif mode == "discard_prior_scope":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["initial_scope"],
        )
        session.on_input(case["query"], now_ms=100)
        session.submit(now_ms=110)
        delayed_devices = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )
        session.set_scope(case["target_scope"], now_ms=120)
        after_late = session.receive_response(delayed_devices, now_ms=150)
        _assert_document_privacy_and_passive(after_late, label=case["id"])
        assert len(after_late["content"]["results"]) == expected["results_len"]
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert session.discarded_responses[-1]["reason"] == expected["reason"]

    else:
        pytest.fail(f"Unsupported delayed-tenant mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DATA["debounce_cases"],
    ids=[c["id"] for c in ST01_CASES_DATA["debounce_cases"]],
)
def test_st01_debounce_mock_cases(case: dict[str, Any]) -> None:
    mode = case["mode"]
    expected = case["expected"]

    if mode == "coalesce":
        session = _new_session(
            ST01_CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        for event in case["events"]:
            doc = session.on_input(event["text"], now_ms=event["at_ms"])
            assert doc["content"]["state"] == expected["debouncing_state"]
            assert doc["boundary"]["aria_busy"] is expected["debouncing_aria_busy"]
        assert session.dispatched_requests == []

        before = session.tick(case["tick_before_ms"])
        assert before["content"]["state"] == expected["debouncing_state"]
        assert session.dispatched_requests == []

        due = session.tick(case["tick_due_ms"])
        _assert_document_privacy_and_passive(due, label=case["id"])
        assert due["content"]["state"] == expected["due_state"]
        assert due["boundary"]["aria_busy"] is expected["due_aria_busy"]
        assert len(session.dispatched_requests) == expected["dispatches"]
        assert session.dispatched_requests[0]["query"] == expected["query"]

    elif mode == "submit_override":
        session = _new_session(
            ST01_CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        session.on_input(case["query"], now_ms=case["input_at_ms"])
        submitted = session.submit(now_ms=case["submit_at_ms"])
        assert submitted["content"]["state"] == expected["state_after_submit"]
        session.tick(case["later_tick_ms"])
        assert len(session.dispatched_requests) == expected["dispatches"]
        assert session.dispatched_requests[0]["query"] == expected["query"]

    elif mode == "escape_cancel":
        session = _new_session(
            ST01_CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        session.on_input(case["query"], now_ms=case["input_at_ms"])
        escaped = session.handle_key("Escape", now_ms=case["escape_at_ms"])
        assert escaped["content"]["state"] == expected["state_after_escape"]
        session.tick(case["later_tick_ms"])
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif mode == "blank_clear":
        index = _index(ST01_CASES_DATA)
        session = _new_session(
            ST01_CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        in_flight_resp = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )
        dispatches_before = len(session.dispatched_requests)
        cleared = session.on_input(case["clear_text"], now_ms=30)
        assert cleared["content"]["state"] == expected["state_after_clear"]
        assert len(cleared["content"]["results"]) == expected["results_len"]
        assert (
            len(session.dispatched_requests) - dispatches_before
            == expected["dispatches_during_clear"]
        )
        after_late = session.receive_response(in_flight_resp, now_ms=40)
        assert after_late["content"]["state"] == expected["state_after_clear"]
        assert (
            session.discarded_responses[-1]["disposition"]
            == expected["late_response_disposition"]
        )

    elif mode == "scope_change_cancel":
        session = _new_session(
            ST01_CASES_DATA,
            initial_scope=case["scope"],
            debounce_ms=case["debounce_ms"],
        )
        session.on_input(case["query"], now_ms=case["input_at_ms"])
        changed = session.set_scope(
            case["new_scope"], now_ms=case["scope_change_at_ms"]
        )
        assert changed["content"]["state"] == expected["state_after_scope_change"]
        session.tick(case["later_tick_ms"])
        assert len(session.dispatched_requests) == expected["dispatches"]

    else:
        pytest.fail(f"Unsupported debounce mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DATA["back_button_cases"],
    ids=[c["id"] for c in ST01_CASES_DATA["back_button_cases"]],
)
def test_st01_back_button_cases(case: dict[str, Any]) -> None:
    index = _index(ST01_CASES_DATA)
    mode = case["mode"]
    expected = case["expected"]

    if mode == "restore_shared_cache":
        session = _new_session(ST01_CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=60,
        )

        back_doc = session.go_back(now_ms=70)
        _assert_document_privacy_and_passive(back_doc, label=case["id"])
        assert back_doc["route"]["url"] == expected["url_after_back"]
        assert back_doc["content"]["state"] == expected["state"]
        assert back_doc["content"]["history"]["can_go_back"] is expected["can_go_back"]
        assert (
            back_doc["content"]["history"]["can_go_forward"]
            is expected["can_go_forward"]
        )
        assert any(
            r["display_name"] == expected["expected_display_name"]
            for r in back_doc["content"]["results"]
        )
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif mode == "discard_delayed_forward":
        session = _new_session(ST01_CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        forward_delayed = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )
        session.go_back(now_ms=60)
        after_late = session.receive_response(forward_delayed, now_ms=90)
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert after_late["route"]["url"] == expected["url_after_back"]
        assert any(
            r["display_name"] == expected["expected_display_name"]
            for r in after_late["content"]["results"]
        )

    elif mode == "rebind_after_tenant_change":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["scope"],
        )
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=60,
        )

        session.swap_tenant(
            ST01_CASES_DATA["tenants"][case["target_tenant"]], now_ms=70
        )
        back_doc = session.go_back(now_ms=80)
        assert (
            session.last_navigation["prior_tenant_history_rebound"]
            is expected["prior_tenant_history_rebound"]
        )
        assert len(back_doc["content"]["results"]) == expected["results_before_settled"]

        rebound_req = session.dispatched_requests[-1]
        assert (
            rebound_req["request_tenant_id"]
            == ST01_CASES_DATA["tenants"][case["target_tenant"]]
        )
        assert rebound_req["tenant_epoch"] == session.tenant_epoch
        settled = session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, rebound_req), now_ms=90
        )
        _assert_document_privacy_and_passive(
            settled,
            forbidden_substrings=tuple(expected["forbidden_substrings"]),
            label=case["id"],
        )
        assert any(
            r["display_name"] == expected["expected_tenant_b_name"]
            for r in settled["content"]["results"]
        )

    elif mode == "shared_catalog_across_tenant_swap":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=case["initial_tenant"],
            initial_scope=case["scope"],
        )
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=60,
        )

        session.swap_tenant(
            ST01_CASES_DATA["tenants"][case["target_tenant"]], now_ms=70
        )
        back_doc = session.go_back(now_ms=80)
        assert (
            session.last_navigation["prior_tenant_history_rebound"]
            is expected["prior_tenant_history_rebound"]
        )
        assert back_doc["content"]["state"] == expected["state"]
        assert back_doc["route"]["url"] == expected["url_after_back"]
        assert any(
            r["display_name"] == expected["expected_display_name"]
            for r in back_doc["content"]["results"]
        )
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif mode == "restore_selected_handle":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=case["tenant_key"],
            initial_scope=case["scope"],
        )
        session.on_input(case["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        session.handle_key("ArrowDown")
        selected = session.handle_key("Enter")
        assert selected["content"]["selected"]["selection_handle"] == expected["selected_handle"]

        session.on_input(case["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=60,
        )

        back_doc = session.go_back(now_ms=70)
        assert back_doc["route"]["url"] == expected["url_after_back"]
        active_desc = back_doc["search_controls"]["combobox"]["aria_activedescendant"]
        assert active_desc is not None and active_desc.startswith(
            expected["expected_activedescendant_prefix"]
        )

    elif mode == "root_noop":
        session = _new_session(ST01_CASES_DATA, initial_scope=case["scope"])
        root_doc = session.go_back(now_ms=10)
        assert root_doc["content"]["history"]["can_go_back"] is expected["can_go_back"]
        assert session.last_navigation["moved"] is expected["moved"]
        assert session.last_navigation["reason"] == expected["reason"]

    else:
        pytest.fail(f"Unsupported back-button mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DATA["keyboard_cases"],
    ids=[c["id"] for c in ST01_CASES_DATA["keyboard_cases"]],
)
def test_st01_keyboard_selection_cases(case: dict[str, Any]) -> None:
    index = _index(ST01_CASES_DATA)
    mode = case["mode"]
    expected = case["expected"]
    session = _new_session(ST01_CASES_DATA, initial_scope=case["scope"])

    if mode == "navigate_options":
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        ready = session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        assert len(ready["content"]["results"]) == expected["result_count"]
        assert (
            ready["search_controls"]["combobox"]["aria_expanded"]
            is expected["aria_expanded_initial"]
        )
        assert ready["search_controls"]["combobox"]["aria_activedescendant"] is None

        observed = []
        for key in case["keys"]:
            doc = session.handle_key(key)
            observed.append(doc["search_controls"]["combobox"]["aria_activedescendant"])
        assert observed == expected["activedescendant_sequence"]

    elif mode == "select_with_enter":
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        doc = session.document()
        for key in case["keys"]:
            doc = session.handle_key(key)
        _assert_document_privacy_and_passive(doc, label=case["id"])
        assert doc["content"]["selected"]["selection_handle"] == expected["selection_handle"]
        assert doc["content"]["selected"]["target_route"] == expected["target_route"]
        assert (
            doc["search_controls"]["combobox"]["aria_expanded"]
            is expected["aria_expanded_after"]
        )
        assert expected["announcement_prefix"] in doc["boundary"]["aria"]["message"]

    elif mode == "select_with_space":
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        doc = session.document()
        for key in case["keys"]:
            doc = session.handle_key(key)
        _assert_document_privacy_and_passive(doc, label=case["id"])
        assert doc["content"]["selected"]["result_type"] == expected["result_type"]
        assert doc["content"]["selected"]["selection_handle"].startswith(
            expected["handle_prefix"]
        )
        assert doc["content"]["selected"]["target_route"].startswith(
            expected["route_prefix"]
        )
        assert (
            doc["search_controls"]["combobox"]["aria_expanded"]
            is expected["aria_expanded_after"]
        )
        assert expected["announcement_prefix"] in doc["boundary"]["aria"]["message"]

    elif mode == "submit_without_active":
        session.on_input(case["query"], now_ms=10)
        doc = session.handle_key(case["keys"][0], now_ms=20)
        assert doc["content"]["state"] == expected["state"]
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif mode == "exit_no_trap":
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        doc = session.document()
        for key in case["keys"]:
            doc = session.handle_key(key)
        assert (
            doc["search_controls"]["combobox"]["aria_expanded"]
            is expected["aria_expanded"]
        )
        assert (
            doc["search_controls"]["combobox"]["aria_activedescendant"]
            is expected["aria_activedescendant"]
        )
        assert doc["wcag"]["focus_trapped"] is expected["focus_trapped"]

    else:
        pytest.fail(f"Unsupported keyboard mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DATA["boundary_cases"],
    ids=[c["id"] for c in ST01_CASES_DATA["boundary_cases"]],
)
def test_st01_boundary_cases(case: dict[str, Any]) -> None:
    index = _index(ST01_CASES_DATA)
    mode = case["mode"]
    expected = case["expected"]

    if mode == "slow_threshold":
        session = _new_session(ST01_CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=0)
        loading = session.submit(now_ms=0)
        assert loading["content"]["state"] == expected["loading_state"]
        assert loading["boundary"]["aria_busy"] is expected["aria_busy"]
        assert loading["boundary"]["aria"]["aria_live"] == expected["politeness"]
        assert (
            session.tick(case["elapsed_loading_ms"])["content"]["state"]
            == expected["loading_state"]
        )
        slow = session.tick(case["elapsed_slow_ms"])
        assert slow["content"]["state"] == expected["slow_state"]
        assert slow["boundary"]["aria_busy"] is expected["aria_busy"]
        assert slow["boundary"]["aria"]["aria_live"] == expected["politeness"]

    elif mode == "empty_results":
        session = _new_session(ST01_CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=10)
        session.submit(now_ms=20)
        empty = session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        assert empty["content"]["state"] == expected["state"]
        assert empty["boundary"]["aria_busy"] is expected["aria_busy"]
        assert empty["boundary"]["aria"]["aria_live"] == expected["politeness"]
        assert len(empty["content"]["results"]) == expected["results_len"]

    elif mode == "syntax_error":
        session = _new_session(ST01_CASES_DATA, initial_scope=case["scope"])
        session.on_input(case["query"], now_ms=10)
        err_doc = session.submit(now_ms=20)
        assert err_doc["content"]["state"] == expected["state"]
        assert err_doc["content"]["error"]["code"] == expected["code"]
        assert err_doc["content"]["error"]["reason"] == expected["reason"]
        assert err_doc["content"]["error"]["retryable"] is expected["retryable"]
        assert err_doc["boundary"]["aria"]["aria_live"] == expected["politeness"]

    elif mode == "http_statuses":
        for variant in case["variants"]:
            session = _new_session(ST01_CASES_DATA, initial_scope=case["scope"])
            session.on_input(case["query"], now_ms=10)
            session.submit(now_ms=20)
            req = session.dispatched_requests[-1]
            out = session.receive_response(
                {
                    "request_seq": req["request_seq"],
                    "tenant_epoch": req["tenant_epoch"],
                    "request_tenant_id": req["request_tenant_id"],
                    "scope": req["scope"],
                    "http_status": variant["http_status"],
                },
                now_ms=30,
            )
            assert out["content"]["state"] == variant["expected_state"], variant[
                "http_status"
            ]
            assert out["content"]["error"]["code"] == variant["expected_code"], variant[
                "http_status"
            ]
            assert (
                out["content"]["error"]["retryable"] is variant["expected_retryable"]
            ), variant["http_status"]
            assert out["boundary"]["aria"]["aria_live"] == expected["politeness"], (
                variant["http_status"]
            )

    else:
        pytest.fail(f"Unsupported boundary mode {mode!r}")


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DATA["url_cases"],
    ids=[c["id"] for c in ST01_CASES_DATA["url_cases"]],
)
def test_st01_url_cases(case: dict[str, Any]) -> None:
    expected = case["expected"]
    if expected.get("ok"):
        parsed = model.parse_search_route(case["path"])
        assert parsed.scope == expected["scope"]
        assert parsed.q == expected["q"]
        assert parsed.limit == expected["limit"]
        roundtrip = model.parse_search_route(parsed.to_url())
        assert roundtrip == parsed
    elif expected["error"] == "security":
        with pytest.raises(model.SearchSecurityError) as exc_info:
            model.parse_search_route(case["path"])
        assert exc_info.value.code == expected["code"]
    else:
        with pytest.raises(model.SearchInterfaceError):
            model.parse_search_route(case["path"])


def test_parent_t01_fixture_compatibility_cases() -> None:
    """Verify every case in the parent T01 fixture still passes cleanly."""
    index = _index(PARENT_FIXTURE_DATA)

    for case in PARENT_FIXTURE_DATA["scope_cases"]:
        session = _new_session(
            PARENT_FIXTURE_DATA,
            tenant_key=case["tenant_key"],
            membership_key=case["membership_key"],
            principal_kind=PrincipalKind(case["principal_kind"]),
            initial_scope=case["scope"],
        )
        session.on_input(case["query"], now_ms=10)
        doc = session.submit(now_ms=20)
        expected = case["expected"]
        assert doc["access"]["status"] == expected["access"], case["id"]
        if expected["access"] == "denied" or expected["state"] == "error":
            assert doc["content"]["state"] == expected["state"], case["id"]
            assert session.dispatched_requests == [], case["id"]
            continue
        settled = session.receive_response(
            _execute_dispatched(
                PARENT_FIXTURE_DATA, index, session.dispatched_requests[-1]
            ),
            now_ms=30,
        )
        assert settled["content"]["state"] == expected["state"], case["id"]
        assert settled["content"]["collections_searched"] == expected["collections"], (
            case["id"]
        )

    for case in PARENT_FIXTURE_DATA["url_cases"]:
        exp = case["expected"]
        if exp.get("ok"):
            parsed = model.parse_search_route(case["path"])
            assert parsed.scope == exp["scope"]
            assert parsed.q == exp["q"]
            assert parsed.limit == exp["limit"]
        elif exp["error"] == "security":
            with pytest.raises(model.SearchSecurityError) as exc_info:
                model.parse_search_route(case["path"])
            assert exc_info.value.code == exp["code"]
        else:
            with pytest.raises(model.SearchInterfaceError):
                model.parse_search_route(case["path"])


# --- 3. Package-specific invariants & three-collections guarantees ------------


def test_invariant_query_type_dataset_and_three_collections_separation() -> None:
    # Exact scope-to-plane, collection, and type table verification.
    expected_scope_matrix = {
        "inventory": (
            Plane.PRIVATE_USER_DEVICE,
            ("user_data",),
            ("device", "installation"),
            "tenant:read",
        ),
        "devices": (
            Plane.PRIVATE_USER_DEVICE,
            ("user_data",),
            ("device",),
            "tenant:read",
        ),
        "installations": (
            Plane.PRIVATE_USER_DEVICE,
            ("user_data",),
            ("installation",),
            "tenant:read",
        ),
        "catalog": (
            Plane.SHARED_CATALOG,
            ("hardware_catalog", "software_catalog"),
            (
                "hardware_product",
                "hardware_vendor",
                "software_product",
                "software_package",
            ),
            "catalog:read",
        ),
        "hardware_catalog": (
            Plane.SHARED_CATALOG,
            ("hardware_catalog",),
            ("hardware_product", "hardware_vendor"),
            "catalog:read",
        ),
        "software_catalog": (
            Plane.SHARED_CATALOG,
            ("software_catalog",),
            ("software_product", "software_package"),
            "catalog:read",
        ),
    }
    assert set(model.SCOPE_BY_NAME) == set(expected_scope_matrix)
    for scope_name, (plane, cols, types, req_scope) in expected_scope_matrix.items():
        spec = model.SCOPE_BY_NAME[scope_name]
        assert spec.plane is plane
        assert spec.collections == cols
        assert spec.allowed_types == types
        assert spec.required_scope == req_scope

    index = _index(ST01_CASES_DATA)

    # Shared catalog query matching private inventory labels never crosses into user_data.
    cat_session = _new_session(
        ST01_CASES_DATA, tenant_key="tenant_a", initial_scope="catalog"
    )
    cat_session.on_input("aurora", now_ms=10)
    cat_session.submit(now_ms=20)
    cat_req = cat_session.dispatched_requests[-1]
    assert cat_req["request_tenant_id"] is None
    assert cat_req["plane"] == "shared_catalog"
    cat_doc = cat_session.receive_response(
        _execute_dispatched(ST01_CASES_DATA, index, cat_req), now_ms=30
    )
    assert cat_doc["content"]["collections_searched"] == [
        "hardware_catalog",
        "software_catalog",
    ]
    assert all(
        r["collection"] in {"hardware_catalog", "software_catalog"}
        for r in cat_doc["content"]["results"]
    )
    assert "Alpha Lab Aurora 14" not in json.dumps(cat_doc)
    assert "Beta Field Aurora 14" not in json.dumps(cat_doc)

    # Private tenant_a inventory query never leaks tenant_b or shared_catalog items.
    priv_session = _new_session(
        ST01_CASES_DATA, tenant_key="tenant_a", initial_scope="inventory"
    )
    priv_session.on_input("aurora", now_ms=10)
    priv_session.submit(now_ms=20)
    priv_req = priv_session.dispatched_requests[-1]
    assert priv_req["request_tenant_id"] == ST01_CASES_DATA["tenants"]["tenant_a"]
    priv_doc = priv_session.receive_response(
        _execute_dispatched(ST01_CASES_DATA, index, priv_req), now_ms=30
    )
    assert priv_doc["content"]["collections_searched"] == ["user_data"]
    assert [r["display_name"] for r in priv_doc["content"]["results"]] == [
        "Alpha Lab Aurora 14"
    ]
    assert "Beta Field Aurora 14" not in json.dumps(priv_doc)
    assert "Aurora 14 Laptop" not in json.dumps(priv_doc)

    # Tied top_candidates with limit=1 remains ambiguous and truncated with typed handles.
    auth_cat = model.authorize_search_scope(
        scope="catalog",
        current_tenant_id=None,
        membership=None,
        principal_kind=PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
    )
    limited = model.execute_scoped_search(
        index,
        auth=auth_cat,
        query="nimbus",
        limit=1,
        request_id="22222222-2222-4222-8222-222222222222",
        metadata_by_id=ST01_CASES_DATA["metadata_by_id"],
    )
    assert limited["truncated"] is True
    assert limited["ambiguous"] is True
    assert len(limited["results"]) == 1
    assert len(limited["top_candidates"]) == 3
    assert any(h.startswith("prd_") for h in limited["top_candidates"])
    assert any(h.startswith("swp_") for h in limited["top_candidates"])
    assert any(h.startswith("pkg_") for h in limited["top_candidates"])


def test_invariant_multi_epoch_tenant_fencing_and_out_of_order_rejection() -> None:
    index = _index(ST01_CASES_DATA)
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]
    tenant_b = ST01_CASES_DATA["tenants"]["tenant_b"]

    # Round-trip A -> B -> A: epoch-1 Tenant A response cannot render at epoch-3 Tenant A!
    session = _new_session(
        ST01_CASES_DATA, tenant_key="tenant_a", initial_scope="inventory"
    )
    session.on_input("aurora", now_ms=10)
    session.submit(now_ms=20)
    epoch1_req = session.dispatched_requests[-1]
    epoch1_resp = _execute_dispatched(ST01_CASES_DATA, index, epoch1_req)

    session.swap_tenant(tenant_b, now_ms=30)
    assert session.tenant_epoch == 2
    session.swap_tenant(tenant_a, now_ms=40)
    assert session.tenant_epoch == 3

    after_epoch1 = session.receive_response(epoch1_resp, now_ms=50)
    assert after_epoch1["content"]["state"] == "idle"
    assert after_epoch1["content"]["results"] == []
    assert session.discarded_responses[-1]["disposition"] == "discarded_prior_tenant"
    assert session.discarded_responses[-1]["reason"] == "tenant_epoch_mismatch"

    # Out-of-order same-tenant request_seq < current is discarded as stale.
    session.on_input("aurora", now_ms=60)
    session.submit(now_ms=70)
    stale_seq_resp = _execute_dispatched(
        ST01_CASES_DATA, index, session.dispatched_requests[-1]
    )
    session.on_input("render-node", now_ms=80)
    session.submit(now_ms=90)
    current_resp = _execute_dispatched(
        ST01_CASES_DATA, index, session.dispatched_requests[-1]
    )

    after_stale = session.receive_response(stale_seq_resp, now_ms=100)
    assert after_stale["content"]["state"] == "loading"
    assert session.discarded_responses[-1]["disposition"] == "discarded_stale_request"
    assert session.discarded_responses[-1]["reason"] == "superseded_or_cancelled"

    settled = session.receive_response(current_resp, now_ms=110)
    assert settled["content"]["state"] == "ready"
    assert sorted(r["display_name"] for r in settled["content"]["results"]) == [
        "Alpha Nimbus CLI",
        "Alpha Render Node",
    ]


def test_explicit_unverified_unknown_metadata_and_opaque_handles() -> None:
    index = _index(ST01_CASES_DATA)

    # Shared catalog keeps verified vs unverified explicit.
    cat_session = _new_session(ST01_CASES_DATA, initial_scope="catalog")
    cat_session.on_input("nimbus", now_ms=10)
    cat_session.submit(now_ms=20)
    cat_doc = cat_session.receive_response(
        _execute_dispatched(
            ST01_CASES_DATA, index, cat_session.dispatched_requests[-1]
        ),
        now_ms=30,
    )
    by_name = {r["display_name"]: r for r in cat_doc["content"]["results"]}
    assert by_name["Nimbus GPU"]["verification_state"] == "unverified"
    assert by_name["Nimbus GPU"]["unverified"] is True
    assert by_name["Nimbus GPU"]["confidence_tier"] == "evidence_backed"
    assert by_name["Nimbus"]["verification_state"] == "verified"
    assert by_name["Nimbus"]["unverified"] is False
    _assert_document_privacy_and_passive(cat_doc, label="catalog.nimbus")

    # Tenant B installation keeps explicit unknown confidence/verification.
    b_session = _new_session(
        ST01_CASES_DATA, tenant_key="tenant_b", initial_scope="installations"
    )
    b_session.on_input("orbit", now_ms=10)
    b_session.submit(now_ms=20)
    b_doc = b_session.receive_response(
        _execute_dispatched(
            ST01_CASES_DATA, index, b_session.dispatched_requests[-1]
        ),
        now_ms=30,
    )
    _assert_document_privacy_and_passive(
        b_doc,
        forbidden_substrings=(
            ST01_CASES_DATA["tenants"]["tenant_a"],
            "e2b00001-2222-4222-8222-222222222222",
        ),
        label="tenant_b.installations",
    )
    assert ST01_CASES_DATA["tenants"]["tenant_b"] not in json.dumps(b_doc["content"])
    assert ST01_CASES_DATA["tenants"]["tenant_b"] not in json.dumps(b_doc["route"])
    inst_item = b_doc["content"]["results"][0]
    assert inst_item["verification_state"] == "unknown"
    assert inst_item["confidence_tier"] == "unknown"
    assert inst_item["unverified"] is True
    assert inst_item["selection_handle"].startswith("inst_")
    assert inst_item["target_route"].startswith("/devices/dev_")

    # Verify opaque_result_handle deterministic format across all 6 result types.
    for rtype, spec in model.RESULT_TYPE_BY_NAME.items():
        handle = model.opaque_result_handle(rtype, "synthetic-record-1")
        assert handle.startswith(spec.handle_prefix)
        assert len(handle) == len(spec.handle_prefix) + spec.handle_hex_len
        assert handle == model.opaque_result_handle(rtype, "synthetic-record-1")
        assert "synthetic-record-1" not in handle
        assert shell_security.private_value_kind(handle) is None


def test_wcag_aria_combobox_listbox_and_passive_only_contract() -> None:
    assert shell_a11y.validate_a11y_contract(shell_a11y.a11y_contract()) == ()

    session = _new_session(ST01_CASES_DATA, initial_scope="catalog")
    doc = session.document()
    _assert_document_privacy_and_passive(doc, label="initial.wcag")

    assert doc["page"]["heading"] == {
        "level": 1,
        "id": model.PAGE_HEADING_ID,
        "text": model.PAGE_TITLE,
    }
    assert doc["page"]["skip_link"] == {
        "href": "#main-content",
        "text": "Skip to main content",
        "first_focusable": True,
    }
    landmark_roles = {lm["role"] for lm in doc["page"]["landmarks"]}
    assert {"banner", "navigation", "main", "contentinfo"} <= landmark_roles
    assert {r["aria_live"] for r in doc["live_regions"]} == {"polite", "assertive"}

    combobox = doc["search_controls"]["combobox"]
    assert combobox["role"] == "combobox"
    assert combobox["aria_controls"] == model.LISTBOX_ID
    assert combobox["aria_autocomplete"] == "list"
    assert doc["search_controls"]["listbox"]["role"] == "listbox"
    assert doc["search_controls"]["scope_selector"]["role"] == "radiogroup"
    assert len(doc["search_controls"]["scope_selector"]["options"]) == len(
        model.SCOPE_SPECS
    )

    assert doc["wcag"]["heading_levels"] == [1, 2]
    assert doc["wcag"]["status_text_not_color_only"] is True
    assert doc["wcag"]["focus_trapped"] is False
    assert doc["wcag"]["target_size_px"] >= 44
    assert doc["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert set(shell_a11y.WCAG_CRITERIA) <= set(doc["wcag"]["criteria"])


# --- 4. Fail-closed negative controls & adversarial edge cases ---------------


@pytest.mark.parametrize(
    "control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS]
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    index = _index(ST01_CASES_DATA)
    expected = control["expected"]
    assert expected["must_deny"] is True
    op = control["operation"]

    if op == "debounce_early_tick":
        session = _new_session(
            ST01_CASES_DATA,
            initial_scope=control["scope"],
            debounce_ms=control["debounce_ms"],
        )
        session.on_input(control["query"], now_ms=control["input_at_ms"])
        for tick_ms in control["early_ticks_ms"]:
            doc = session.tick(tick_ms)
            assert doc["content"]["state"] == expected["state"]
            assert doc["boundary"]["aria_busy"] is expected["aria_busy"]
            assert len(session.dispatched_requests) == expected["dispatches"]

    elif op == "debounce_cancelled_no_fire":
        session_esc = _new_session(
            ST01_CASES_DATA,
            initial_scope=control["scope"],
            debounce_ms=control["debounce_ms"],
        )
        session_esc.on_input(control["query"], now_ms=100)
        esc_doc = session_esc.handle_key("Escape", now_ms=150)
        assert esc_doc["content"]["state"] == expected["state"]
        session_esc.tick(600)
        assert len(session_esc.dispatched_requests) == expected["dispatches"]

        session_clr = _new_session(
            ST01_CASES_DATA,
            initial_scope=control["scope"],
            debounce_ms=control["debounce_ms"],
        )
        session_clr.on_input(control["query"], now_ms=100)
        clr_doc = session_clr.on_input("", now_ms=150)
        assert clr_doc["content"]["state"] == expected["state"]
        session_clr.tick(600)
        assert len(session_clr.dispatched_requests) == expected["dispatches"]

    elif op == "debounce_cancelled_on_tenant_swap":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=control["initial_tenant"],
            initial_scope=control["scope"],
            debounce_ms=control["debounce_ms"],
        )
        session.on_input(control["query"], now_ms=control["input_at_ms"])
        swapped = session.swap_tenant(
            ST01_CASES_DATA["tenants"][control["target_tenant"]],
            now_ms=control["swap_at_ms"],
        )
        assert swapped["content"]["state"] == expected["state"]
        assert (
            swapped["session_state"]["pending_debounce"]
            is expected["pending_debounce"]
        )
        session.tick(control["later_tick_ms"])
        assert len(session.dispatched_requests) == expected["dispatches"]

    elif op == "tampered_epoch_tenant_id_rejected":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=control["initial_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["query"], now_ms=100)
        session.submit(now_ms=110)
        delayed_a = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )

        session.swap_tenant(
            ST01_CASES_DATA["tenants"][control["target_tenant"]], now_ms=120
        )
        session.on_input(control["query"], now_ms=130)
        session.submit(now_ms=140)
        current_req = session.dispatched_requests[-1]

        tampered = dict(delayed_a)
        tampered["request_seq"] = current_req["request_seq"]
        tampered["tenant_epoch"] = session.tenant_epoch
        tampered["request_tenant_id"] = ST01_CASES_DATA["tenants"][
            control["initial_tenant"]
        ]
        doc = session.receive_response(tampered, now_ms=150)
        assert doc["content"]["state"] == expected["state"]
        assert doc["content"]["results"] == expected["results"]
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert session.discarded_responses[-1]["reason"] == expected["reason"]

    elif op == "cross_tenant_item_rejected":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=control["active_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["query"], now_ms=10)
        session.submit(now_ms=20)
        resp = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )
        poisoned = dict(resp["results"][0])
        poisoned["tenant_id"] = ST01_CASES_DATA["tenants"][control["foreign_tenant"]]
        resp["results"] = [poisoned]
        doc = session.receive_response(resp, now_ms=30)
        assert doc["content"]["state"] == expected["state"]
        assert doc["content"]["error"]["code"] == expected["code"]
        assert doc["content"]["error"]["reason"] == expected["reason"]
        assert doc["content"]["results"] == expected["results"]

    elif op == "wrong_collection_plane_rejected":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=control["active_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["query"], now_ms=10)
        session.submit(now_ms=20)
        resp = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )
        resp["results"] = [control["poisoned_item"]]
        doc = session.receive_response(resp, now_ms=30)
        assert doc["content"]["state"] == expected["state"]
        assert doc["content"]["error"]["code"] == expected["code"]
        assert doc["content"]["error"]["reason"] == expected["reason"]
        assert doc["content"]["results"] == expected["results"]

        with pytest.raises(model.SearchSecurityError) as exc_info:
            model.project_typed_result(control["mismatched_raw_hit"])
        assert exc_info.value.code == expected["projection_security_code"]

    elif op == "back_button_tenant_isolation":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=control["initial_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        session.on_input(control["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=60,
        )

        swapped = session.swap_tenant(
            ST01_CASES_DATA["tenants"][control["target_tenant"]], now_ms=70
        )
        assert (
            swapped["session_state"]["private_cache_tenants"]
            == expected["private_cache_tenants_after_swap"]
        )

        back_doc = session.go_back(now_ms=80)
        assert (
            session.last_navigation["prior_tenant_history_rebound"]
            is expected["prior_tenant_history_rebound"]
        )
        assert back_doc["content"]["results"] == []
        settled = session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=90,
        )
        _assert_document_privacy_and_passive(
            settled,
            forbidden_substrings=tuple(expected["forbidden_substrings"]),
            label=control["control_id"],
        )

    elif op == "back_button_stale_forward_discarded":
        session = _new_session(ST01_CASES_DATA, initial_scope=control["scope"])
        session.on_input(control["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        session.on_input(control["second_query"], now_ms=40)
        session.submit(now_ms=50)
        forward_delayed = _execute_dispatched(
            ST01_CASES_DATA, index, session.dispatched_requests[-1]
        )
        session.go_back(now_ms=60)
        after_late = session.receive_response(forward_delayed, now_ms=90)
        assert session.discarded_responses[-1]["disposition"] == expected["disposition"]
        assert after_late["route"]["url"] == expected["url_after_back"]

    elif op == "back_button_revoked_tenant_denied":
        session = _new_session(
            ST01_CASES_DATA,
            tenant_key=control["initial_tenant"],
            initial_scope=control["scope"],
        )
        session.on_input(control["first_query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        session.on_input(control["second_query"], now_ms=40)
        session.submit(now_ms=50)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=60,
        )

        session.swap_tenant(
            ST01_CASES_DATA["tenants"][control["target_tenant"]], now_ms=70
        )
        back_doc = session.go_back(now_ms=80)
        assert back_doc["access"]["status"] == expected["access"]
        assert back_doc["content"]["state"] == expected["state"]
        assert back_doc["boundary"]["code"] == expected["code"]
        assert back_doc["content"]["results"] == expected["results"]

    elif op == "invalid_or_inactive_keyboard":
        session = _new_session(ST01_CASES_DATA, initial_scope=control["scope"])
        for bad_key in control["unsupported_keys"]:
            with pytest.raises(model.SearchInterfaceError):
                session.handle_key(bad_key)

        for nav_key in ("ArrowDown", "Home", "End"):
            empty_doc = session.handle_key(nav_key)
            assert empty_doc["search_controls"]["combobox"]["aria_activedescendant"] is None
            assert empty_doc["search_controls"]["combobox"]["aria_expanded"] is False

        session.on_input(control["query"], now_ms=10)
        session.submit(now_ms=20)
        session.receive_response(
            _execute_dispatched(ST01_CASES_DATA, index, session.dispatched_requests[-1]),
            now_ms=30,
        )
        no_select = session.handle_key("Space")
        assert no_select["content"]["selected"] is expected["selected"]

        session.handle_key("ArrowDown")
        escaped = session.handle_key("Escape")
        assert (
            escaped["search_controls"]["combobox"]["aria_expanded"]
            is expected["aria_expanded"]
        )
        assert (
            escaped["search_controls"]["combobox"]["aria_activedescendant"]
            is expected["aria_activedescendant"]
        )
        assert escaped["wcag"]["focus_trapped"] is expected["focus_trapped"]
        after_space = session.handle_key("Space")
        assert after_space["content"]["selected"] is expected["selected"]

    elif op == "unauthorized_scope_variants":
        for variant in control["variants"]:
            session = _new_session(
                ST01_CASES_DATA,
                tenant_key=variant["tenant_key"],
                membership_key=variant["membership_key"],
                principal_kind=PrincipalKind(variant["principal_kind"]),
                initial_scope=variant["scope"],
            )
            session.on_input(variant["query"], now_ms=10)
            doc = session.submit(now_ms=20)
            assert doc["content"]["state"] == variant["expected_state"], variant["id"]
            assert doc["content"]["results"] == [], variant["id"]
            if variant["expected_state"] == "denied":
                assert doc["boundary"]["code"] == variant["expected_code"], variant["id"]
                assert doc["content"]["error"]["reason"] == variant["expected_reason"], (
                    variant["id"]
                )
            else:
                assert doc["content"]["error"]["code"] == variant["expected_code"], variant[
                    "id"
                ]
                assert doc["content"]["error"]["reason"] == variant["expected_reason"], (
                    variant["id"]
                )
            assert session.dispatched_requests == [], variant["id"]

    elif op == "unsafe_urls_rejected":
        for entry in control["urls"]:
            if entry["error"] == "security":
                with pytest.raises(model.SearchSecurityError) as exc_info:
                    model.parse_search_route(entry["path"])
                assert exc_info.value.code == entry["code"], entry["path"]
            else:
                with pytest.raises(model.SearchInterfaceError):
                    model.parse_search_route(entry["path"])

    elif op == "malformed_and_privacy_guards":
        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, bad_payload in enumerate(control["bad_fixtures"]):
                bad_path = Path(tmpdir) / f"bad_{idx}.json"
                bad_path.write_text(json.dumps(bad_payload), encoding="utf-8")
                with pytest.raises(model.SearchInterfaceError):
                    model.load_fixture(bad_path)

        for priv_key in control["private_keys_to_reject"]:
            with pytest.raises(shell_security.ShellSecurityError):
                shell_security.assert_no_private_keys(
                    {priv_key: "synthetic-placeholder"}, "test"
                )

        with pytest.raises(model.SearchSecurityError):
            model._safe_error(http_status=400, code="UAD_AUTH_FORBIDDEN")

        session = _new_session(ST01_CASES_DATA, initial_scope="catalog")
        doc = session.document()
        assert doc["capabilities"] == expected["capabilities"]

    else:
        pytest.fail(f"Unsupported control operation {op!r}")


def test_adversarial_edge_controls_fail_closed() -> None:
    tenant_a = ST01_CASES_DATA["tenants"]["tenant_a"]
    tenant_b = ST01_CASES_DATA["tenants"]["tenant_b"]
    membership_a = ST01_CASES_DATA["memberships"]["tenant_a_active"]

    # Constructor and helper input validation.
    for bad_kwargs in (
        {"initial_scope": "unknown_scope"},
        {"debounce_ms": -1},
        {"debounce_ms": True},
        {"slow_threshold_ms": 0},
        {"slow_threshold_ms": False},
        {"limit": 0},
        {"limit": True},
    ):
        with pytest.raises(model.SearchInterfaceError):
            model.SearchInterfaceSession(
                tenant_id=tenant_a, membership=membership_a, **bad_kwargs
            )

    with pytest.raises(model.SearchInterfaceError):
        model.opaque_result_handle("unknown_type", "id-1")
    with pytest.raises(model.SearchInterfaceError):
        model.opaque_result_handle("device", "")
    with pytest.raises(model.SearchInterfaceError):
        model.authorize_search_scope(
            scope="unknown_scope",
            current_tenant_id=tenant_a,
            membership=membership_a,
            principal_kind=PrincipalKind.INTERACTIVE_USER,
            scopes={"tenant:read"},
        )
    with pytest.raises(model.SearchInterfaceError):
        model.authorize_search_scope(
            scope="devices",
            current_tenant_id=tenant_a,
            membership={"status": "suspended", "tenant_id": tenant_a},
            principal_kind=PrincipalKind.INTERACTIVE_USER,
            scopes={"tenant:read"},
        )

    # Mismatched membership tenant_id and missing tenant context fail closed.
    mismatched_auth = model.authorize_search_scope(
        scope="devices",
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_b, "scopes": ["tenant:read"]},
        principal_kind=PrincipalKind.INTERACTIVE_USER,
        scopes={"tenant:read"},
    )
    assert not mismatched_auth.allowed
    assert mismatched_auth.denial_code == "UAD_AUTH_TENANT_MISMATCH"

    missing_tenant_auth = model.authorize_search_scope(
        scope="devices",
        current_tenant_id=None,
        membership=membership_a,
        principal_kind=PrincipalKind.INTERACTIVE_USER,
        scopes={"tenant:read"},
    )
    assert not missing_tenant_auth.allowed
    assert missing_tenant_auth.denial_code == "UAD_AUTH_FORBIDDEN"
    assert missing_tenant_auth.denial_reason == "tenant_context_missing"

    # Error catalog & projection guards.
    with pytest.raises(model.SearchSecurityError) as exc_unk_err:
        model._safe_error(http_status=500, code="UAD_NONEXISTENT")
    assert exc_unk_err.value.code == "unknown_error_code"

    with pytest.raises(model.SearchInterfaceError):
        model.project_typed_result(
            {
                "type": "hardware_product",
                "id": "uad-hw-prod:aurora-14",
                "plane": "shared_catalog",
                "display_name": "Aurora 14 Laptop",
            },
            metadata={"verification_state": "invalid_state"},
        )

    # Malformed async responses and non-string input fail closed.
    index = _index(ST01_CASES_DATA)
    session = _new_session(ST01_CASES_DATA, initial_scope="catalog")
    with pytest.raises(model.SearchInterfaceError):
        session.on_input(123, now_ms=10)  # type: ignore[arg-type]
    with pytest.raises(model.SearchInterfaceError):
        session.set_scope("bogus", now_ms=10)

    session.on_input("aurora", now_ms=10)
    session.submit(now_ms=20)
    req = session.dispatched_requests[-1]
    bad_results_doc = session.receive_response(
        {
            "request_seq": req["request_seq"],
            "tenant_epoch": req["tenant_epoch"],
            "request_tenant_id": req["request_tenant_id"],
            "scope": req["scope"],
            "http_status": 200,
            "results": "not-a-list",
        },
        now_ms=30,
    )
    assert bad_results_doc["content"]["state"] == "error"
    assert bad_results_doc["content"]["error"]["reason"] == "malformed_results"

    # Unknown scope in response is discarded without mutating state.
    unknown_scope_doc = session.receive_response(
        {
            "request_seq": req["request_seq"],
            "tenant_epoch": req["tenant_epoch"],
            "request_tenant_id": req["request_tenant_id"],
            "scope": "unknown_scope",
            "http_status": 200,
            "results": [],
        },
        now_ms=40,
    )
    assert unknown_scope_doc["content"]["state"] == "error"
    assert session.discarded_responses[-1]["disposition"] == "discarded_invalid_scope"

    # Direct execute_scoped_search checks for denied auth and invalid limit.
    denied_exec = model.execute_scoped_search(
        index,
        auth=missing_tenant_auth,
        query="aurora",
        request_id="33333333-3333-4333-8333-333333333333",
    )
    assert denied_exec["http_status"] == 403
    assert denied_exec["results"] == []

    allowed_cat = model.authorize_search_scope(
        scope="catalog",
        current_tenant_id=None,
        membership=None,
        principal_kind=PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
    )
    bad_limit_exec = model.execute_scoped_search(
        index,
        auth=allowed_cat,
        query="aurora",
        limit=True,  # type: ignore[arg-type]
        request_id="44444444-4444-4444-8444-444444444444",
    )
    assert bad_limit_exec["http_status"] == 400
    assert bad_limit_exec["reason"] == "invalid_limit"

    # navigate_url rejects unsafe URLs with SearchSecurityError.
    with pytest.raises(model.SearchSecurityError) as exc_nav:
        session.navigate_url(f"/search?scope=inventory&tenant_id={tenant_a}", now_ms=50)
    assert exc_nav.value.code == "private_value_in_url"


# --- 5. Scoped verification report & explicit unexercised capabilities --------


def build_contract_verification_report() -> dict[str, Any]:
    """Assemble deterministic offline ST02 contract report without mutating files."""
    st01_total_cases = sum(
        len(ST01_CASES_DATA[group]) for group in REQUIRED_CASE_GROUPS
    )
    parent_total_cases = sum(
        len(PARENT_FIXTURE_DATA[group]) for group in REQUIRED_CASE_GROUPS
    )
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "contract": "e15-13-search-interface",
        "contract_version": ST01_CASES_DATA["contract_version"],
        "command": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e15_wp13_st02_verify_search_interface_contract.py "
            "tests/contracts/test_e15_wp13_st01_search_interface.py "
            "apps/dashboard/search/interface/"
            "test_e15_wp13_provide_accessible_scoped_search_typed_results_a.py"
        ),
        "expected_exit_code": 0,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "explicit_status_states": sorted(ALLOWED_EXPLICIT_STATES),
        "assertions_summary": {
            "query_type_selects_authorized_dataset": True,
            "three_collections_separation_enforced": True,
            "delayed_prior_tenant_results_cannot_render": True,
            "search_debounce_mock_verified": True,
            "back_button_isolation_and_restore_verified": True,
            "keyboard_combobox_listbox_selection_verified": True,
            "explicit_unverified_and_unknown_metadata_preserved": True,
            "wcag_and_passive_only_boundaries_verified": True,
            "contract_doc_tables_and_stdlib_purity_verified": True,
        },
        "exercised": {
            "st01_scope_cases": len(ST01_CASES_DATA["scope_cases"]),
            "st01_delayed_tenant_cases": len(ST01_CASES_DATA["delayed_tenant_cases"]),
            "st01_debounce_cases": len(ST01_CASES_DATA["debounce_cases"]),
            "st01_back_button_cases": len(ST01_CASES_DATA["back_button_cases"]),
            "st01_keyboard_cases": len(ST01_CASES_DATA["keyboard_cases"]),
            "st01_boundary_cases": len(ST01_CASES_DATA["boundary_cases"]),
            "st01_url_cases": len(ST01_CASES_DATA["url_cases"]),
            "st01_total_cases": st01_total_cases,
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_t01_total_cases": parent_total_cases,
            "search_scope_specs": len(model.SCOPE_SPECS),
            "result_type_specs": len(model.RESULT_TYPE_SPECS),
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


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
    assert report["contract"] == "e15-13-search-interface"
    assert report["contract_version"] == "1.0.0"
    assert report["expected_exit_code"] == 0
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert set(report["explicit_status_states"]) == ALLOWED_EXPLICIT_STATES
    assert all(report["assertions_summary"].values())
    assert report["exercised"] == {
        "st01_scope_cases": 12,
        "st01_delayed_tenant_cases": 5,
        "st01_debounce_cases": 5,
        "st01_back_button_cases": 6,
        "st01_keyboard_cases": 5,
        "st01_boundary_cases": 4,
        "st01_url_cases": 9,
        "st01_total_cases": 46,
        "st01_negative_controls": 13,
        "parent_t01_total_cases": 37,
        "search_scope_specs": 6,
        "result_type_specs": 6,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert {item["execution_status"] for item in unexercised} == ALLOWED_EXPLICIT_STATES
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["execution_status"] in ALLOWED_EXPLICIT_STATES
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), (
            item["capability_id"]
        )
