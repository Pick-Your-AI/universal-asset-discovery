"""Offline stdlib-only contract verification suite for UAD-E15-WP01-T01-ST02 (#1110).

Verifies the Dashboard Shell Architecture Contract
(``docs/architecture/contracts/e15-01-architecture-shell.md``) and parent T01
implementation (``apps/dashboard/architecture/shell/``, #1086) against the
sibling ST01 synthetic fixtures (``tests/fixtures/uad/e15/architecture/shell/``,
#1109) and the parent T01 fixture file
(``apps/dashboard/architecture/shell/fixtures.json``).

Package-specific invariant verified:
    Shared shell distinguishes inventory vs public/product catalogs; no
    sensitive data in URL or global cached state.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, zero browser/DOM/DB side effects, synthetic data only. Records
explicit unexercised capabilities without mutating receipts, fixtures, or docs.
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
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
SHELL_DIR = ROOT / "apps" / "dashboard" / "architecture" / "shell"
PARENT_FIXTURE_PATH = SHELL_DIR / "fixtures.json"
PARENT_TEST_PATH = SHELL_DIR / "test_dashboard_shell.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "architecture" / "shell"
ROUTE_QUERY_FIXTURE_PATH = FIXTURE_DIR / "route-and-query-state-cases.json"
TENANT_SWAP_FIXTURE_PATH = FIXTURE_DIR / "tenant-swap-and-cache-isolation-cases.json"
BOUNDARY_A11Y_FIXTURE_PATH = FIXTURE_DIR / "boundary-state-and-a11y-cases.json"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp01_st01_dashboard_architecture.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-01-architecture-shell.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADR_0002_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP01-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP01-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP01-T01-ST02.md"

WORK_ITEM_ID = "UAD-E15-WP01-T01-ST02"
ISSUE_NUMBER = 1110
PARENT_WORK_ITEM_ID = "UAD-E15-WP01-T01"
PARENT_ISSUE_NUMBER = 1086
SIBLING_WORK_ITEM_ID = "UAD-E15-WP01-T01-ST01"
SIBLING_ISSUE_NUMBER = 1109
CONTRACT_NAME = "uad.e15.architecture.shell"
INVARIANT_STATEMENT = (
    "Shared shell distinguishes inventory vs public/product catalogs; "
    "no sensitive data in URL or global cached state."
)

ALL_SCOPES: frozenset[str] = frozenset(
    {"tenant:read", "catalog:read", "consent:read", "privacy:export"}
)

SHELL_MODULE_NAMES: tuple[str, ...] = (
    "dashboard_security",
    "dashboard_a11y",
    "dashboard_routes",
    "dashboard_shell_state",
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
        "id": "browser-dom-css-rendering",
        "capability": "Live browser DOM mounting, CSS layout rendering, and focus-ring painting",
        "status": "not_supported",
        "reason": (
            "Parent shell package is stdlib-only and models landmarks, live regions, "
            "and focus targets structurally without a browser or DOM engine."
        ),
        "contract_section": "9. Deferred",
        "contract_deferred_keyword": "no browser, dom or css rendering",
    },
    {
        "id": "wcag-pixel-contrast-measurement",
        "capability": "WCAG 2.2 AA 1.4.3 pixel contrast measurement across light/dark themes",
        "status": "not_run",
        "reason": (
            "Contrast cannot be measured from Python data structures; deferred until "
            "real UI components render in downstream E15 issues."
        ),
        "contract_section": "9. Deferred",
        "contract_deferred_keyword": "contrast is measured later",
    },
    {
        "id": "live-e13-api-integration",
        "capability": "Live HTTP integration with E13 tenant-scoped and shared-catalog REST endpoints",
        "status": "not_run",
        "reason": (
            "Offline contract suite forbids network transport; E13 API wiring is "
            "deferred to later E15 issues."
        ),
        "contract_section": "9. Deferred",
        "contract_deferred_keyword": "no live api integration",
    },
    {
        "id": "responsive-component-library-and-visual-design",
        "capability": "Rendered 320px/640px/1024px responsive layout, component library, and visual styling",
        "status": "not_run",
        "reason": (
            "Breakpoints and landmark order are verified structurally; visual "
            "components are deferred in E15-01 Section 9."
        ),
        "contract_section": "9. Deferred",
        "contract_deferred_keyword": "responsive layout, component library",
    },
    {
        "id": "platform-matrix-verification-upgrade",
        "capability": "Upgrading project/platform-matrix.yaml platform statuses beyond not-yet-verified",
        "status": "not_run",
        "reason": (
            "E15-01 explicitly leaves project/platform-matrix.yaml at not-yet-verified "
            "and performs zero receipt or matrix mutations."
        ),
        "contract_section": "9. Deferred",
        "contract_deferred_keyword": "not-yet-verified",
    },
    {
        "id": "compute-participation-and-device-control",
        "capability": "Compute job scheduling, collector mutation, or active device control from shell",
        "status": "not_supported",
        "reason": (
            "Shell enforces ADR 0002 passive discovery posture (passive_discovery_only=true, "
            "operational_approval_granted=false); compute/control paths do not exist."
        ),
        "contract_section": "1. Purpose and scope",
        "contract_deferred_keyword": "no route triggers compute",
    },
)


def _load_shell_module(module_name: str) -> Any:
    """Load one parent shell module using a unique uad_e15_wp01_st02_* sys.modules key."""
    unique_name = f"uad_e15_wp01_st02_{module_name}"
    if unique_name in sys.modules:
        return sys.modules[unique_name]
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if str(SHELL_DIR) not in sys.path:
        sys.path.insert(0, str(SHELL_DIR))
    if module_name in sys.modules:
        existing = sys.modules[module_name]
        sys.modules[unique_name] = existing
        return existing
    module_path = SHELL_DIR / f"{module_name}.py"
    spec = importlib.util.spec_from_file_location(unique_name, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {module_name} from {module_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[unique_name] = mod
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


dashboard_security = _load_shell_module("dashboard_security")
dashboard_a11y = _load_shell_module("dashboard_a11y")
dashboard_routes = _load_shell_module("dashboard_routes")
dashboard_shell_state = _load_shell_module("dashboard_shell_state")

ShellSecurityError = dashboard_security.ShellSecurityError

ROUTE_QUERY_FIXTURE: dict[str, Any] = json.loads(
    ROUTE_QUERY_FIXTURE_PATH.read_text(encoding="utf-8")
)
TENANT_SWAP_FIXTURE: dict[str, Any] = json.loads(
    TENANT_SWAP_FIXTURE_PATH.read_text(encoding="utf-8")
)
BOUNDARY_A11Y_FIXTURE: dict[str, Any] = json.loads(
    BOUNDARY_A11Y_FIXTURE_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE: dict[str, Any] = json.loads(
    PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
)
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ADR_0002_DOC: str = ADR_0002_PATH.read_text(encoding="utf-8")
PLATFORM_MATRIX: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
    ):
        yield


def _extract_doc_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(markdown: str, heading: str) -> str:
    marker = f"## {heading}"
    assert marker in markdown, f"Missing section heading {marker!r}"
    after = markdown.split(marker, 1)[1]
    next_heading = re.search(r"\n##\s+", after)
    return after[: next_heading.start()] if next_heading else after


def _imported_roots(source: str) -> tuple[set[str], set[str]]:
    tree = ast.parse(source)
    roots: set[str] = set()
    dotted: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                dotted.add(alias.name)
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            dotted.add(node.module)
            roots.add(node.module.split(".", 1)[0])
    return roots, dotted


def _resolve_tenant(fixture: dict[str, Any], name: str | None) -> str | None:
    if name is None:
        return None
    return fixture["tenants"][name]


def _make_session(
    *,
    tenant: str = "tenant_a",
    authorized: tuple[str, ...] = ("tenant_a", "tenant_b"),
    scopes: frozenset[str] = ALL_SCOPES,
    fixture: dict[str, Any] = TENANT_SWAP_FIXTURE,
) -> Any:
    tenants = fixture["tenants"]
    return dashboard_shell_state.ShellSession(
        tenant_id=tenants[tenant],
        authorized_tenants={tenants[name] for name in authorized},
        scopes=scopes,
    )


def build_verification_report() -> dict[str, Any]:
    """Assemble an immutable in-memory verification report without disk mutations."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_fixture_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "contract": CONTRACT_NAME,
        "invariant": INVARIANT_STATEMENT,
        "offline_only": True,
        "live_network_used": False,
        "live_browser_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "platform_matrix_status": "not-yet-verified",
        "exercised": {
            "route_specs": len(dashboard_routes.ROUTE_SPECS),
            "st01_route_cases": len(ROUTE_QUERY_FIXTURE["route_cases"]),
            "st01_route_negative_controls": len(ROUTE_QUERY_FIXTURE["route_negative_controls"]),
            "st01_query_state_cases": len(ROUTE_QUERY_FIXTURE["query_state_cases"]),
            "st01_query_state_negative_controls": len(
                ROUTE_QUERY_FIXTURE["query_state_negative_controls"]
            ),
            "st01_cursor_cases": len(ROUTE_QUERY_FIXTURE["cursor_omission_and_reset_cases"]),
            "st01_tenant_swap_cases": len(TENANT_SWAP_FIXTURE["tenant_swap_cases"]),
            "st01_tenant_negative_controls": len(TENANT_SWAP_FIXTURE["negative_controls"]),
            "st01_denied_route_cases": len(BOUNDARY_A11Y_FIXTURE["denied_route_cases"]),
            "st01_timeline_cases": len(BOUNDARY_A11Y_FIXTURE["loading_slow_empty_ready_timelines"]),
            "st01_http_boundary_cases": len(BOUNDARY_A11Y_FIXTURE["http_boundary_cases"]),
            "st01_boundary_negative_controls": len(
                BOUNDARY_A11Y_FIXTURE["boundary_negative_controls"]
            ),
            "st01_a11y_negative_controls": len(BOUNDARY_A11Y_FIXTURE["a11y_negative_controls"]),
            "parent_routes": len(PARENT_FIXTURE["routes"]),
            "parent_query_states": len(PARENT_FIXTURE["query_states"]),
            "parent_tenant_switches": len(PARENT_FIXTURE["tenant_switches"]),
            "parent_boundaries": len(PARENT_FIXTURE["boundaries"]),
            "parent_a11y_mutations": len(PARENT_FIXTURE["a11y_mutations"]),
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Static stdlib, passive-shell, secret-hygiene, and doc alignment -----


def test_shell_modules_are_stdlib_offline_and_have_no_global_mutable_caches() -> None:
    expected_files = {
        *(f"{name}.py" for name in SHELL_MODULE_NAMES),
        "fixtures.json",
        "test_dashboard_shell.py",
    }
    actual_files = {p.name for p in SHELL_DIR.iterdir() if p.is_file()}
    assert expected_files <= actual_files

    for name in SHELL_MODULE_NAMES:
        src = (SHELL_DIR / f"{name}.py").read_text(encoding="utf-8")
        roots, dotted = _imported_roots(src)
        assert not (roots & FORBIDDEN_RUNTIME_IMPORTS), (name, roots & FORBIDDEN_RUNTIME_IMPORTS)
        assert not (dotted & FORBIDDEN_URLLIB_SUBMODULES), (
            name,
            dotted & FORBIDDEN_URLLIB_SUBMODULES,
        )

        tree = ast.parse(src)
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assert not target.id.startswith("_private_cache"), (name, target.id)
                        assert not target.id.startswith("_shared_cache"), (name, target.id)
            assert not (
                isinstance(node, ast.FunctionDef)
                and any(
                    word in node.name.lower()
                    for word in ("trigger_compute", "start_compute", "mutate_collector")
                )
            ), (name, node.name)


def test_fixtures_are_synthetic_sanitized_and_free_of_secrets() -> None:
    fixture_paths = (
        ROUTE_QUERY_FIXTURE_PATH,
        TENANT_SWAP_FIXTURE_PATH,
        BOUNDARY_A11Y_FIXTURE_PATH,
        PARENT_FIXTURE_PATH,
    )
    for path in fixture_paths:
        raw = path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(raw) is None, (path.name, pat.pattern)
        data = json.loads(raw)
        assert data.get("synthetic") is True, path.name

    for st01_path in (
        ROUTE_QUERY_FIXTURE_PATH,
        TENANT_SWAP_FIXTURE_PATH,
        BOUNDARY_A11Y_FIXTURE_PATH,
    ):
        payload = json.loads(st01_path.read_text(encoding="utf-8"))
        assert payload["contract"] == CONTRACT_NAME
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["parent_issue"] == PARENT_ISSUE_NUMBER
        assert "synthetic" in str(payload.get("note", "")).lower()


def test_contract_doc_three_collections_prompts_and_platform_matrix_alignment() -> None:
    assert _extract_doc_block(CONTRACT_DOC, "ROUTE TABLE") == dashboard_routes.render_route_table()
    assert (
        _extract_doc_block(CONTRACT_DOC, "BOUNDARY TABLE")
        == dashboard_shell_state.render_boundary_table()
    )

    for token in (
        "#1086",
        "#1109",
        "#1110",
        "apps/dashboard/architecture/shell/",
        "docs/architecture/three-collections.md",
        "docs/adrs/0002-passive-source-contract.md",
        "not-yet-verified",
    ):
        assert token in CONTRACT_DOC, token

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "no route triggers compute" in CONTRACT_DOC.lower()
    assert "separate entry points" in ADR_0002_DOC.lower()

    assert "not-yet-verified" in PLATFORM_MATRIX["statuses"]
    assert len(PLATFORM_MATRIX["platforms"]) >= 20
    for entry in PLATFORM_MATRIX["platforms"]:
        assert entry["status"] == "not-yet-verified", entry["platform"]
        assert entry["evidence"] is None, entry["platform"]

    for prompt_path in (T01_PROMPT_PATH, ST01_PROMPT_PATH, ST02_PROMPT_PATH):
        assert prompt_path.is_file(), prompt_path
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP01-T01-ST02" in st02_prompt
    assert "Shared shell distinguishes inventory vs public/product catalogs" in st02_prompt
    assert ST01_TEST_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()


# --- 2. Fixture replay (ST01 + parent golden fixture) ---------------------


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["route_cases"],
    ids=lambda item: item["id"],
)
def test_st01_route_cases(case: dict[str, Any]) -> None:
    tenant_id = _resolve_tenant(ROUTE_QUERY_FIXTURE, case["tenant"])
    expected = case["expected"]
    match = dashboard_routes.match_route(case["path"])
    assert match is not None
    assert match.route.name == expected["route"]
    assert match.route.plane.value == expected["plane"]
    assert match.route.required_scope == expected["required_scope"]
    assert match.route.badge == expected["badge"]
    assert dashboard_routes.route_tenant_context(match.route, tenant_id) == tenant_id


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["route_negative_controls"],
    ids=lambda item: item["id"],
)
def test_st01_route_negative_controls(case: dict[str, Any]) -> None:
    tenant_id = _resolve_tenant(ROUTE_QUERY_FIXTURE, case["tenant"])
    expected = case["expected"]
    if "error" in expected and not expected["matched"]:
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_routes.match_route(case["path"])
        assert exc_info.value.code == expected["error"]
        return

    match = dashboard_routes.match_route(case["path"])
    assert (match is not None) is expected["matched"]
    if match is None:
        return
    assert match.route.name == expected["route"]
    assert match.route.plane.value == expected["plane"]
    with pytest.raises(ShellSecurityError) as exc_info:
        dashboard_routes.route_tenant_context(match.route, tenant_id)
    assert exc_info.value.code == expected["error"]


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["query_state_cases"],
    ids=lambda item: item["id"],
)
def test_st01_valid_query_state_cases(case: dict[str, Any]) -> None:
    state = dashboard_routes.parse_query_state(case["query"])
    assert state.to_query() == case["expected"]["canonical"]


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["query_state_negative_controls"],
    ids=lambda item: item["id"],
)
def test_st01_query_state_negative_controls(case: dict[str, Any]) -> None:
    with pytest.raises(ShellSecurityError) as exc_info:
        dashboard_routes.parse_query_state(case["query"])
    assert exc_info.value.code == case["expected"]["error"]


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["cursor_omission_and_reset_cases"],
    ids=lambda item: item["id"],
)
def test_st01_cursor_omission_and_reset_cases(case: dict[str, Any]) -> None:
    expected = case["expected"]
    initial = dashboard_routes.QueryState(**case["initial"])
    assert initial.to_query() == expected["initial_query"]
    updated = initial.with_changes(**case["changes"])
    assert updated.to_query() == expected["updated_query"]
    assert updated.cursor == expected["updated_cursor"]


@pytest.mark.parametrize(
    "case",
    TENANT_SWAP_FIXTURE["tenant_swap_cases"],
    ids=lambda item: item["id"],
)
def test_st01_tenant_swap_cases(case: dict[str, Any]) -> None:
    tenants = TENANT_SWAP_FIXTURE["tenants"]
    expected = case["expected"]
    session = _make_session(
        tenant=case["from"],
        authorized=tuple(case["authorized"]),
        scopes=frozenset(case["scopes"]),
    )
    if case["route"] is not None:
        session.navigate(case["route"], query=case["query"], now_ms=0)
    elif case["query"]:
        session.query_state = dashboard_routes.parse_query_state(case["query"])
    if case["initial_cursor"] is not None:
        session.query_state = session.query_state.with_changes(cursor=case["initial_cursor"])
    for tenant_name, entries in case["seed_private"].items():
        for key, value in entries.items():
            session.cache_put(tenant_id=tenants[tenant_name], key=key, value=value)
    for key, value in case["seed_shared"].items():
        session.cache_put_shared(key=key, value=value)
    if case["initial_view_items"]:
        session.settle(items=tuple(case["initial_view_items"]), http_status=200)

    boundary = session.swap_tenant(tenants[case["to"]], now_ms=10)
    assert session.tenant_id == tenants[expected["active_tenant"]]
    assert boundary.status == expected["status"]
    assert boundary.aria_busy is expected["aria_busy"]
    assert boundary.announcement["aria_live"] == expected["politeness"]
    assert boundary.focus == expected["focus"]
    assert (boundary.error.code if boundary.error else None) == expected["code"]
    assert list(session.private_cache_tenants) == expected["private_cache_tenants"]
    assert list(session.shared_cache_keys) == expected["shared_cache_keys"]
    assert len(session.view_items) == expected["view_items_count"]
    assert session.query_state.cursor == expected["cursor"]
    assert session.query_state.to_query() == expected["canonical_query"]


@pytest.mark.parametrize(
    "case",
    TENANT_SWAP_FIXTURE["negative_controls"],
    ids=lambda item: item["id"],
)
def test_st01_tenant_and_cache_negative_controls(case: dict[str, Any]) -> None:
    tenants = TENANT_SWAP_FIXTURE["tenants"]
    op = case["op"]
    expected_error = case["expected"]["error"]

    if op == "init_session":
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_shell_state.ShellSession(
                tenant_id=tenants[case["tenant"]],
                authorized_tenants={tenants[name] for name in case["authorized"]},
                scopes=ALL_SCOPES,
            )
        assert exc_info.value.code == expected_error
        return

    session = _make_session(
        tenant=case.get("active", "tenant_a"),
        authorized=tuple(case.get("authorized", ("tenant_a", "tenant_b"))),
    )
    with pytest.raises(ShellSecurityError) as exc_info:
        if op == "swap_tenant":
            session.swap_tenant(tenants[case["target"]], now_ms=0)
        elif op == "cache_get":
            session.cache_get(tenant_id=tenants[case["target"]], key=case["key"])
        elif op == "cache_put":
            session.cache_put(
                tenant_id=tenants[case["target"]],
                key=case["key"],
                value=case["value"],
            )
        elif op == "cache_put_shared":
            session.cache_put_shared(key=case["key"], value=case["value"])
        else:
            raise AssertionError(f"Unsupported negative control op: {op}")
    assert exc_info.value.code == expected_error


@pytest.mark.parametrize(
    "case",
    BOUNDARY_A11Y_FIXTURE["denied_route_cases"],
    ids=lambda item: item["id"],
)
def test_st01_denied_and_unknown_route_cases(case: dict[str, Any]) -> None:
    expected = case["expected"]
    session = _make_session(scopes=frozenset(case["scopes"]))
    boundary = session.navigate(case["path"], now_ms=0)
    assert boundary.status == expected["status"]
    assert boundary.error is not None
    assert boundary.error.code == expected["code"]
    assert boundary.announcement["aria_live"] == expected["politeness"]
    assert boundary.announcement["role"] == expected["role"]
    assert boundary.focus == expected["focus"]
    assert boundary.aria_busy is expected["aria_busy"]
    assert len(session.view_items) == expected["view_items_count"]
    forbidden_substr = expected.get("forbid_message_substring")
    if forbidden_substr:
        assert forbidden_substr not in boundary.announcement["message"].lower()


@pytest.mark.parametrize(
    "case",
    BOUNDARY_A11Y_FIXTURE["loading_slow_empty_ready_timelines"],
    ids=lambda item: item["id"],
)
def test_st01_loading_slow_empty_and_ready_timelines(case: dict[str, Any]) -> None:
    session = _make_session(authorized=("tenant_a",))
    initial = session.navigate(case["path"], now_ms=case["start_ms"])
    assert initial.status == "loading"
    assert initial.aria_busy is True
    assert initial.announcement["aria_live"] == "polite"
    assert initial.focus == "status-region"

    for step in case["ticks"]:
        tick_state = session.tick(step["now_ms"])
        exp = step["expected"]
        assert tick_state.status == exp["status"]
        assert tick_state.aria_busy is exp["aria_busy"]
        assert tick_state.announcement["aria_live"] == exp["politeness"]
        assert tick_state.announcement["role"] == exp["role"]
        assert tick_state.focus == exp["focus"]

    settle_cfg = case["settle"]
    settled = session.settle(
        items=tuple(settle_cfg["items"]),
        http_status=settle_cfg["http_status"],
    )
    exp = settle_cfg["expected"]
    assert settled.status == exp["status"]
    assert settled.aria_busy is exp["aria_busy"]
    assert settled.announcement["aria_live"] == exp["politeness"]
    assert settled.announcement["role"] == exp["role"]
    assert settled.focus == exp["focus"]
    assert settled.announcement["message"] == exp["message"]
    assert len(session.view_items) == exp["view_items_count"]


@pytest.mark.parametrize(
    "case",
    BOUNDARY_A11Y_FIXTURE["http_boundary_cases"],
    ids=lambda item: item["id"],
)
def test_st01_http_boundary_cases(case: dict[str, Any]) -> None:
    expected = case["expected"]
    session = _make_session(authorized=("tenant_a",))
    session.navigate("/inventory", now_ms=0)
    boundary = session.settle(
        items=tuple(case.get("items", ())),
        http_status=case["http_status"],
    )
    assert boundary.status == expected["status"]
    assert (boundary.error.code if boundary.error else None) == expected["code"]
    if boundary.error is not None:
        assert boundary.error.retryable is expected["retryable"]
    assert boundary.announcement["aria_live"] == expected["politeness"]
    assert boundary.announcement["role"] == expected["role"]
    assert boundary.focus == expected["focus"]
    assert boundary.aria_busy is expected["aria_busy"]
    if "error_message" in expected:
        assert boundary.error is not None
        assert boundary.error.message == expected["error_message"]
    if "announcement_message" in expected:
        assert boundary.announcement["message"] == expected["announcement_message"]


@pytest.mark.parametrize(
    "case",
    BOUNDARY_A11Y_FIXTURE["boundary_negative_controls"],
    ids=lambda item: item["id"],
)
def test_st01_boundary_negative_controls(case: dict[str, Any]) -> None:
    session = _make_session(authorized=("tenant_a",))
    session.navigate("/inventory", now_ms=0)
    with pytest.raises(ShellSecurityError) as exc_info:
        session.settle(http_status=case["http_status"], code=case["code"])
    assert exc_info.value.code == case["expected"]["error"]


@pytest.mark.parametrize(
    "case",
    BOUNDARY_A11Y_FIXTURE["a11y_negative_controls"],
    ids=lambda item: item["id"],
)
def test_st01_a11y_negative_controls(case: dict[str, Any]) -> None:
    op = case["op"]
    if op == "replace_contract":
        contract: Any = copy.deepcopy(case["value"])
    else:
        contract = copy.deepcopy(dashboard_a11y.a11y_contract())
        if op == "set":
            target = contract
            for key in case["path"][:-1]:
                target = target[key]
            target[case["path"][-1]] = case["value"]
        elif op == "remove_landmark":
            contract["landmarks"] = [
                item for item in contract["landmarks"] if item["role"] != case["value"]
            ]
        elif op == "remove_live_region":
            contract["live_regions"] = [
                item for item in contract["live_regions"] if item["role"] != case["value"]
            ]
        elif op == "remove_keyboard":
            contract["keyboard"].remove(case["value"])
        elif op == "remove_criterion":
            contract["wcag_criteria"].remove(case["value"])
        else:
            raise AssertionError(f"Unsupported a11y negative control op: {op}")

    issues = dashboard_a11y.validate_a11y_contract(contract)
    assert case["expected"] in issues, (case["id"], issues)


def test_parent_fixture_golden_cases_also_pass_without_drift() -> None:
    assert PARENT_FIXTURE["synthetic"] is True
    for case in PARENT_FIXTURE["routes"]:
        tenant = _resolve_tenant(PARENT_FIXTURE, case["tenant"])
        expected = case["expected"]
        try:
            match = dashboard_routes.match_route(case["path"])
        except ShellSecurityError as exc:
            assert expected.get("error") == exc.code, case["id"]
            continue
        assert (match is not None) is expected["matched"], case["id"]
        if match is not None:
            assert match.route.name == expected["route"], case["id"]
            assert match.route.plane.value == expected["plane"], case["id"]
            if "error" in expected:
                with pytest.raises(ShellSecurityError) as exc_info:
                    dashboard_routes.route_tenant_context(match.route, tenant)
                assert exc_info.value.code == expected["error"], case["id"]
            else:
                assert dashboard_routes.route_tenant_context(match.route, tenant) == tenant

    for case in PARENT_FIXTURE["query_states"]:
        expected = case["expected"]
        if expected["valid"]:
            assert dashboard_routes.parse_query_state(case["query"]).to_query() == expected["canonical"]
        else:
            with pytest.raises(ShellSecurityError) as exc_info:
                dashboard_routes.parse_query_state(case["query"])
            assert exc_info.value.code == expected["error"], case["id"]


# --- 3. Package-specific invariants: inventory vs catalog plane separation --


def test_invariant_route_plane_classification_badges_and_tenant_context_rules() -> None:
    private_routes = [
        spec
        for spec in dashboard_routes.ROUTE_SPECS
        if spec.plane is dashboard_routes.Plane.PRIVATE_USER_DEVICE
    ]
    shared_routes = [
        spec
        for spec in dashboard_routes.ROUTE_SPECS
        if spec.plane is dashboard_routes.Plane.SHARED_CATALOG
    ]
    assert len(private_routes) == 7
    assert len(shared_routes) == 2
    assert {spec.badge for spec in private_routes} == {"Private Tenant Inventory"}
    assert {spec.badge for spec in shared_routes} == {"Shared Public Catalog"}
    assert {spec.name for spec in shared_routes} == {"catalog-hardware", "catalog-software"}

    tenant_a = ROUTE_QUERY_FIXTURE["tenants"]["tenant_a"]
    for spec in private_routes:
        assert spec.template.startswith(("/inventory", "/privacy"))
        assert dashboard_routes.route_tenant_context(spec, tenant_a) == tenant_a
        for bad_tenant in (None, "", "not-a-uuid", tenant_a + "-extra"):
            with pytest.raises(ShellSecurityError) as exc_info:
                dashboard_routes.route_tenant_context(spec, bad_tenant)
            expected_code = (
                "tenant_context_required" if bad_tenant is None else "tenant_context_invalid"
            )
            assert exc_info.value.code == expected_code

    for spec in shared_routes:
        assert spec.template.startswith("/catalog/")
        assert dashboard_routes.route_tenant_context(spec, None) is None
        for leaked_tenant in (tenant_a, "invalid-tenant", ""):
            with pytest.raises(ShellSecurityError) as exc_info:
                dashboard_routes.route_tenant_context(spec, leaked_tenant)
            assert exc_info.value.code == "tenant_context_on_shared_catalog"


def test_invariant_route_templates_and_path_normalization_fail_closed() -> None:
    templates = [spec.template for spec in dashboard_routes.ROUTE_SPECS]
    assert len(set(templates)) == len(templates)
    for spec in dashboard_routes.ROUTE_SPECS:
        for forbidden in ("tenant_id", "device_id", "serial", "udid", "enrollment", "{", "}"):
            assert forbidden not in spec.template, (spec.name, forbidden)

    for bad_path in (
        "inventory",
        "",
        "   ",
        "/inventory\tdevices",
        "/inventory/./devices",
        "/inventory/../catalog/hardware",
        "/inventory#fragment",
        "https://example.invalid/inventory",
        None,
    ):
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_routes.match_route(bad_path)  # type: ignore[arg-type]
        assert exc_info.value.code == "invalid_path"

    assert dashboard_routes.match_route("/") is None
    assert dashboard_routes.match_route("/inventory/unknown") is None


# --- 4. Package-specific invariants: no sensitive data in URL state ---------


def test_invariant_url_query_state_rejects_all_forbidden_keys_and_private_values() -> None:
    for key in sorted(dashboard_security.FORBIDDEN_PRIVATE_KEYS):
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_routes.parse_query_state(f"{key}=synthetic-placeholder")
        assert exc_info.value.code == "forbidden_query_key", key

    for key_variant in ("tenant_id", "device_id", "enrollment_id", "cursor", "raw_payload", "mac_address"):
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_routes.parse_query_state(f"{key_variant}=EXAMPLE-SYNTHETIC")
        assert exc_info.value.code == "forbidden_query_key", key_variant

    private_values = (
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "synthetic.operator@example.com",
        "02:00:00:00:00:01",
        "0123456789abcdef0123456789abcdef",
        "serial:EXAMPLE-0001",
        "tenant=EXAMPLE-TENANT",
        "device:EXAMPLE-DEVICE",
        "udid=EXAMPLE-UDID",
        "enrollment:EXAMPLE-ENROLL",
        "email:synthetic@example.invalid",
        "token=EXAMPLE-TOKEN",
        "secret:EXAMPLE-SECRET",
    )
    for bad_val in private_values:
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_routes.parse_query_state(f"q={bad_val}")
        assert exc_info.value.code == "private_query_value", bad_val

    for bad_filter_val in ("02:00:00:00:00:01", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "0123456789abcdef"):
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_routes.parse_query_state(f"filter=status:{bad_filter_val}")
        assert exc_info.value.code == "private_query_value", bad_filter_val


def test_invariant_url_query_state_boundaries_and_cursor_reset_semantics() -> None:
    assert dashboard_routes.parse_query_state("page_size=1").page_size == 1
    assert dashboard_routes.parse_query_state("page_size=200").page_size == 200
    assert dashboard_routes.parse_query_state(f"q={'x' * 200}").q == "x" * 200

    for bad_size in ("0", "201", "-1", "abc", "1.5"):
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_routes.parse_query_state(f"page_size={bad_size}")
        assert exc_info.value.code == "invalid_page_size"

    with pytest.raises(ShellSecurityError) as exc_len:
        dashboard_routes.parse_query_state(f"q={'x' * 201}")
    assert exc_len.value.code == "query_value_too_long"

    with pytest.raises(ShellSecurityError) as exc_type:
        dashboard_routes.parse_query_state(123)  # type: ignore[arg-type]
    assert exc_type.value.code == "invalid_query_state"

    for ctrl_char in ("%00", "%0A", "%0D", "%1F", "%7F"):
        with pytest.raises(ShellSecurityError) as exc_ctrl:
            dashboard_routes.parse_query_state(f"q=example{ctrl_char}text")
        assert exc_ctrl.value.code == "query_value_control_char"

    state = dashboard_routes.QueryState(
        sort="name",
        order="asc",
        filter="platform:macos",
        q="workstation",
        page_size=25,
        cursor="EXAMPLE-CURSOR-01",
    )
    assert "cursor" not in state.to_query()
    # Idempotent filter assignment preserves cursor; changing any filter field resets cursor.
    assert state.with_changes(sort="name").cursor == "EXAMPLE-CURSOR-01"
    for change in (
        {"sort": "vendor"},
        {"order": "desc"},
        {"filter": "platform:linux"},
        {"q": "laptop"},
        {"page_size": 50},
    ):
        updated = state.with_changes(**change, cursor="EXAMPLE-CURSOR-02")
        assert updated.cursor is None, change

    with pytest.raises(ValueError):
        state.with_changes(tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")


# --- 5. Package-specific invariants: no sensitive data in cached state ------


def test_invariant_cache_rejects_every_forbidden_key_variant_without_mutation() -> None:
    session = _make_session()
    tenant_a = TENANT_SWAP_FIXTURE["tenants"]["tenant_a"]

    key_variants = (
        "tenant_id",
        "tenantId",
        "Tenant-ID",
        "device_id",
        "deviceId",
        "serial",
        "serial_number",
        "hardware_serial",
        "udid",
        "enrollment_id",
        "mac_address",
        "raw_payload",
        "raw_value",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "authorization",
        "credential",
        "password",
        "private_key",
        "secret",
        "session_id",
        "token",
        "email",
    )
    for variant in key_variants:
        for payload in (
            {variant: "EXAMPLE-PLACEHOLDER"},
            {"wrapper": [{"nested": {variant: "EXAMPLE-PLACEHOLDER"}}]},
            ({"tuple_item": {variant.upper(): "EXAMPLE-PLACEHOLDER"}},),
        ):
            with pytest.raises(ShellSecurityError) as exc_priv:
                session.cache_put(tenant_id=tenant_a, key="safe_key", value=payload)
            assert exc_priv.value.code == "private_key_forbidden", variant

            with pytest.raises(ShellSecurityError) as exc_shared:
                session.cache_put_shared(key="safe_shared_key", value=payload)
            assert exc_shared.value.code == "private_key_forbidden", variant

    assert session.private_cache_tenants == ()
    assert session.shared_cache_keys == ()
    assert session.cache_get(tenant_id=tenant_a, key="safe_key") is None
    assert session.cache_get_shared("safe_shared_key") is None


def test_invariant_multi_session_isolation_and_invalid_swap_non_mutation() -> None:
    tenant_a = TENANT_SWAP_FIXTURE["tenants"]["tenant_a"]
    tenant_b = TENANT_SWAP_FIXTURE["tenants"]["tenant_b"]

    session_a = _make_session(tenant="tenant_a", authorized=("tenant_a", "tenant_b"))
    session_b = _make_session(tenant="tenant_b", authorized=("tenant_a", "tenant_b"))

    session_a.cache_put(tenant_id=tenant_a, key="summary", value={"synthetic_count": 7})
    session_b.cache_put(tenant_id=tenant_b, key="summary", value={"synthetic_count": 2})

    # Separate shell sessions never share private state.
    assert session_a.cache_get(tenant_id=tenant_a, key="summary") == {"synthetic_count": 7}
    assert session_b.cache_get(tenant_id=tenant_b, key="summary") == {"synthetic_count": 2}
    assert session_a.private_cache_tenants == (tenant_a,)
    assert session_b.private_cache_tenants == (tenant_b,)

    # Invalid target tenant fails closed before mutating active tenant or private cache.
    with pytest.raises(ShellSecurityError) as exc_info:
        session_a.swap_tenant("not-a-valid-uuid", now_ms=0)
    assert exc_info.value.code == "tenant_context_invalid"
    assert session_a.tenant_id == tenant_a
    assert session_a.cache_get(tenant_id=tenant_a, key="summary") == {"synthetic_count": 7}


# --- 6. Boundary state machine, error catalog parity, and WCAG 2.2 AA -------


def test_loading_slow_threshold_and_tick_idempotency() -> None:
    session = _make_session(authorized=("tenant_a",))
    loading = session.navigate("/inventory/observations", now_ms=1000)
    assert loading.status == "loading"
    assert loading.aria_busy is True

    # Negative clock skew does not crash or prematurely trigger slow.
    assert session.tick(900).status == "loading"
    assert session.tick(1000 + dashboard_shell_state.SLOW_THRESHOLD_MS - 1).status == "loading"
    slow = session.tick(1000 + dashboard_shell_state.SLOW_THRESHOLD_MS)
    assert slow.status == "slow"
    assert slow.aria_busy is True
    assert slow.focus == "status-region"

    ready = session.settle(items=({"kind": "synthetic_observation", "count": 1},), http_status=200)
    assert ready.status == "ready"
    assert ready.aria_busy is False
    # Calling tick after settlement does not regress a settled state to slow.
    assert session.tick(999_999).status == "ready"


def test_error_catalog_parity_and_a11y_boundary_invariants() -> None:
    for status, code in dashboard_shell_state.DEFAULT_STATUS_CODE.items():
        err = dashboard_shell_state.error_for(status, None)
        assert err.code == code
        assert err.http_status == status

    fallback_502 = dashboard_shell_state.error_for(502, None)
    assert fallback_502.code is None
    assert fallback_502.message == dashboard_shell_state.GENERIC_MESSAGE
    assert fallback_502.retryable is False

    contract = dashboard_a11y.a11y_contract()
    assert dashboard_a11y.validate_a11y_contract(contract) == ()
    assert [lm["role"] for lm in contract["landmarks"]] == [
        "banner",
        "navigation",
        "main",
        "contentinfo",
    ]
    assert set(contract["wcag_criteria"]) == {
        "1.3.1",
        "1.4.3",
        "2.1.1",
        "2.1.2",
        "2.4.1",
        "2.4.3",
        "2.4.7",
        "2.4.11",
        "2.5.8",
        "3.3.7",
        "4.1.3",
    }

    # Bool as target_size_px must be rejected (bool is a subclass of int in Python).
    bool_size_contract = copy.deepcopy(contract)
    bool_size_contract["target_size_px"] = True
    assert "target_size" in dashboard_a11y.validate_a11y_contract(bool_size_contract)


# --- 7. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_browser_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["platform_matrix_status"] == "not-yet-verified"

    assert report["exercised"]["route_specs"] == 9
    assert report["exercised"]["st01_route_cases"] == 9
    assert report["exercised"]["st01_tenant_swap_cases"] == 5
    assert report["exercised"]["st01_http_boundary_cases"] == 11
    assert report["exercised"]["st01_a11y_negative_controls"] == 12

    deferred_text = _extract_section(CONTRACT_DOC, "9. Deferred").lower()
    purpose_text = _extract_section(CONTRACT_DOC, "1. Purpose and scope").lower()
    doc_corpus = deferred_text + "\n" + purpose_text

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    seen_ids: set[str] = set()
    for item in unexercised:
        assert item["id"] not in seen_ids
        seen_ids.add(item["id"])
        assert item["status"] in {"not_run", "not_supported", "unknown"}
        assert item["capability"]
        assert item["reason"]
        assert item["contract_deferred_keyword"] in doc_corpus, item["id"]
