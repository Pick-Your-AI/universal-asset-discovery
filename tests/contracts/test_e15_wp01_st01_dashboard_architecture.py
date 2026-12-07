"""Offline contract tests for UAD-E15-WP01-T01-ST01 (#1109).

Loads every synthetic fixture under tests/fixtures/uad/e15/architecture/shell/
and verifies tenant-aware route classification (private inventory vs shared
public catalog), URL-safe query state and cursor omission/reset, synthetic
tenant swap with cache isolation, denied routes, loading/slow/empty/ready/error
boundaries, and WCAG 2.2 AA negative controls against the parent T01 shell
modules under apps/dashboard/architecture/shell/.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "architecture" / "shell"
ROUTE_QUERY_FIXTURE_PATH = FIXTURE_DIR / "route-and-query-state-cases.json"
TENANT_SWAP_FIXTURE_PATH = FIXTURE_DIR / "tenant-swap-and-cache-isolation-cases.json"
BOUNDARY_A11Y_FIXTURE_PATH = FIXTURE_DIR / "boundary-state-and-a11y-cases.json"
SHELL_DIR = ROOT / "apps" / "dashboard" / "architecture" / "shell"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-01-architecture-shell.md"

ALL_SCOPES = frozenset({"tenant:read", "catalog:read", "consent:read", "privacy:export"})


def _load_shell_module(module_name: str) -> Any:
    if module_name in sys.modules:
        return sys.modules[module_name]
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    module_path = SHELL_DIR / f"{module_name}.py"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {module_name} from {module_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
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
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")


def _offline_guard():
    return unittest.mock.patch.object(
        socket,
        "create_connection",
        side_effect=AssertionError("no live network allowed in offline contract tests"),
    )


def _resolve_tenant(fixture: dict[str, Any], name: str | None) -> str | None:
    if name is None:
        return None
    return fixture["tenants"][name]


def _extract_doc_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


# --- 1. Fixture inventory, synthetic labeling, and contract alignment -------


def test_all_fixture_files_and_cases_are_labeled_synthetic() -> None:
    discovered = sorted(FIXTURE_DIR.glob("*.json"))
    assert discovered == sorted(
        [
            BOUNDARY_A11Y_FIXTURE_PATH,
            ROUTE_QUERY_FIXTURE_PATH,
            TENANT_SWAP_FIXTURE_PATH,
        ]
    )

    fixture_groups: list[tuple[dict[str, Any], tuple[str, ...]]] = [
        (
            ROUTE_QUERY_FIXTURE,
            (
                "route_cases",
                "route_negative_controls",
                "query_state_cases",
                "query_state_negative_controls",
                "cursor_omission_and_reset_cases",
            ),
        ),
        (
            TENANT_SWAP_FIXTURE,
            ("tenant_swap_cases", "negative_controls"),
        ),
        (
            BOUNDARY_A11Y_FIXTURE,
            (
                "denied_route_cases",
                "loading_slow_empty_ready_timelines",
                "http_boundary_cases",
                "boundary_negative_controls",
                "a11y_negative_controls",
            ),
        ),
    ]

    for payload, sections in fixture_groups:
        assert payload.get("synthetic") is True
        assert payload.get("contract") == "uad.e15.architecture.shell"
        assert payload.get("work_item") == "UAD-E15-WP01-T01-ST01"
        assert payload.get("issue") == 1109
        assert payload.get("parent_issue") == 1086
        assert "synthetic" in str(payload.get("note", "")).lower()

        for section in sections:
            cases = payload[section]
            assert cases, section
            ids = [case["id"] for case in cases]
            assert len(set(ids)) == len(ids), f"duplicate ids in {section}"
            for case in cases:
                assert case.get("synthetic") is True, case["id"]


def test_fixtures_cover_all_routes_statuses_and_match_contract_doc() -> None:
    covered_routes = {case["expected"]["route"] for case in ROUTE_QUERY_FIXTURE["route_cases"]}
    assert covered_routes == {spec.name for spec in dashboard_routes.ROUTE_SPECS}

    covered_statuses = {case["http_status"] for case in BOUNDARY_A11Y_FIXTURE["http_boundary_cases"]}
    expected_statuses = (
        {200}
        | set(dashboard_shell_state.DEFAULT_STATUS_CODE)
        | set(dashboard_shell_state.STATUS_FALLBACK_MESSAGE)
    )
    assert covered_statuses == expected_statuses

    assert _extract_doc_block(CONTRACT_DOC, "ROUTE TABLE") == dashboard_routes.render_route_table()
    assert (
        _extract_doc_block(CONTRACT_DOC, "BOUNDARY TABLE")
        == dashboard_shell_state.render_boundary_table()
    )

    for spec in dashboard_routes.ROUTE_SPECS:
        for forbidden_token in ("tenant_id", "device_id", "serial", "udid", "enrollment", "{"):
            assert forbidden_token not in spec.template, (spec.name, forbidden_token)


# --- 2. Route classification, plane distinction, and URL-safe query state ---


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["route_cases"],
    ids=lambda item: item["id"],
)
def test_route_classification_and_plane_badges(case: dict[str, Any]) -> None:
    tenant_id = _resolve_tenant(ROUTE_QUERY_FIXTURE, case["tenant"])
    expected = case["expected"]

    with _offline_guard():
        match = dashboard_routes.match_route(case["path"])
        assert match is not None
        assert match.route.name == expected["route"]
        assert match.route.plane.value == expected["plane"]
        assert match.route.required_scope == expected["required_scope"]
        assert match.route.badge == expected["badge"]
        resolved = dashboard_routes.route_tenant_context(match.route, tenant_id)
        assert resolved == tenant_id


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["route_negative_controls"],
    ids=lambda item: item["id"],
)
def test_route_negative_controls(case: dict[str, Any]) -> None:
    tenant_id = _resolve_tenant(ROUTE_QUERY_FIXTURE, case["tenant"])
    expected = case["expected"]

    with _offline_guard():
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
def test_valid_url_query_state_cases(case: dict[str, Any]) -> None:
    with _offline_guard():
        state = dashboard_routes.parse_query_state(case["query"])
        assert state.to_query() == case["expected"]["canonical"]


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["query_state_negative_controls"],
    ids=lambda item: item["id"],
)
def test_query_state_negative_controls(case: dict[str, Any]) -> None:
    with _offline_guard():
        with pytest.raises(ShellSecurityError) as exc_info:
            dashboard_routes.parse_query_state(case["query"])
        assert exc_info.value.code == case["expected"]["error"]


@pytest.mark.parametrize(
    "case",
    ROUTE_QUERY_FIXTURE["cursor_omission_and_reset_cases"],
    ids=lambda item: item["id"],
)
def test_cursor_omission_and_reset_cases(case: dict[str, Any]) -> None:
    expected = case["expected"]
    with _offline_guard():
        initial = dashboard_routes.QueryState(**case["initial"])
        assert initial.to_query() == expected["initial_query"]
        updated = initial.with_changes(**case["changes"])
        assert updated.to_query() == expected["updated_query"]
        assert updated.cursor == expected["updated_cursor"]


# --- 3. Synthetic tenant swap and cache isolation ---------------------------


@pytest.mark.parametrize(
    "case",
    TENANT_SWAP_FIXTURE["tenant_swap_cases"],
    ids=lambda item: item["id"],
)
def test_synthetic_tenant_swap_cases(case: dict[str, Any]) -> None:
    tenants = TENANT_SWAP_FIXTURE["tenants"]
    expected = case["expected"]

    with _offline_guard():
        session = dashboard_shell_state.ShellSession(
            tenant_id=tenants[case["from"]],
            authorized_tenants={tenants[name] for name in case["authorized"]},
            scopes=frozenset(case["scopes"]),
        )
        if case["route"] is not None:
            session.navigate(case["route"], query=case["query"], now_ms=0)
        elif case["query"]:
            session.query_state = dashboard_routes.parse_query_state(case["query"])
        if case["initial_cursor"] is not None:
            session.query_state = session.query_state.with_changes(
                cursor=case["initial_cursor"]
            )
        for tenant_name, entries in case["seed_private"].items():
            for key, value in entries.items():
                session.cache_put(
                    tenant_id=tenants[tenant_name], key=key, value=value
                )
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
def test_tenant_and_cache_negative_controls(case: dict[str, Any]) -> None:
    tenants = TENANT_SWAP_FIXTURE["tenants"]
    op = case["op"]
    expected_error = case["expected"]["error"]

    with _offline_guard():
        if op == "init_session":
            with pytest.raises(ShellSecurityError) as exc_info:
                dashboard_shell_state.ShellSession(
                    tenant_id=tenants[case["tenant"]],
                    authorized_tenants={tenants[name] for name in case["authorized"]},
                    scopes=ALL_SCOPES,
                )
            assert exc_info.value.code == expected_error
            return

        session = dashboard_shell_state.ShellSession(
            tenant_id=tenants[case.get("active", "tenant_a")],
            authorized_tenants={
                tenants[name] for name in case.get("authorized", ["tenant_a", "tenant_b"])
            },
            scopes=ALL_SCOPES,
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


# --- 4. Denied route, slow/empty/ready timelines, HTTP boundaries, and a11y -


@pytest.mark.parametrize(
    "case",
    BOUNDARY_A11Y_FIXTURE["denied_route_cases"],
    ids=lambda item: item["id"],
)
def test_denied_and_unknown_route_cases(case: dict[str, Any]) -> None:
    tenants = BOUNDARY_A11Y_FIXTURE["tenants"]
    expected = case["expected"]

    with _offline_guard():
        session = dashboard_shell_state.ShellSession(
            tenant_id=tenants["tenant_a"],
            authorized_tenants={tenants["tenant_a"], tenants["tenant_b"]},
            scopes=frozenset(case["scopes"]),
        )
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
def test_loading_slow_empty_and_ready_timelines(case: dict[str, Any]) -> None:
    tenants = BOUNDARY_A11Y_FIXTURE["tenants"]

    with _offline_guard():
        session = dashboard_shell_state.ShellSession(
            tenant_id=tenants["tenant_a"],
            authorized_tenants={tenants["tenant_a"]},
            scopes=ALL_SCOPES,
        )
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
def test_http_boundary_cases(case: dict[str, Any]) -> None:
    tenants = BOUNDARY_A11Y_FIXTURE["tenants"]
    expected = case["expected"]

    with _offline_guard():
        session = dashboard_shell_state.ShellSession(
            tenant_id=tenants["tenant_a"],
            authorized_tenants={tenants["tenant_a"]},
            scopes=ALL_SCOPES,
        )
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
def test_boundary_negative_controls(case: dict[str, Any]) -> None:
    tenants = BOUNDARY_A11Y_FIXTURE["tenants"]

    with _offline_guard():
        session = dashboard_shell_state.ShellSession(
            tenant_id=tenants["tenant_a"],
            authorized_tenants={tenants["tenant_a"]},
            scopes=ALL_SCOPES,
        )
        session.navigate("/inventory", now_ms=0)
        with pytest.raises(ShellSecurityError) as exc_info:
            session.settle(http_status=case["http_status"], code=case["code"])
        assert exc_info.value.code == case["expected"]["error"]


def test_default_a11y_contract_and_safe_announcements() -> None:
    tenants = BOUNDARY_A11Y_FIXTURE["tenants"]
    with _offline_guard():
        contract = dashboard_a11y.a11y_contract()
        assert dashboard_a11y.validate_a11y_contract(contract) == ()
        for status in dashboard_a11y.STATUS_POLITENESS:
            announcement = dashboard_a11y.announce(status, "UAD_AUTH_FORBIDDEN")
            assert tenants["tenant_a"] not in announcement["message"]
            assert tenants["tenant_b"] not in announcement["message"]
            assert "EXAMPLE" not in announcement["message"]


@pytest.mark.parametrize(
    "case",
    BOUNDARY_A11Y_FIXTURE["a11y_negative_controls"],
    ids=lambda item: item["id"],
)
def test_a11y_negative_controls(case: dict[str, Any]) -> None:
    with _offline_guard():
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
                    item
                    for item in contract["landmarks"]
                    if item["role"] != case["value"]
                ]
            elif op == "remove_live_region":
                contract["live_regions"] = [
                    item
                    for item in contract["live_regions"]
                    if item["role"] != case["value"]
                ]
            elif op == "remove_keyboard":
                contract["keyboard"].remove(case["value"])
            elif op == "remove_criterion":
                contract["wcag_criteria"].remove(case["value"])
            else:
                raise AssertionError(f"Unsupported a11y negative control op: {op}")

        issues = dashboard_a11y.validate_a11y_contract(contract)
        assert case["expected"] in issues, (case["id"], issues)
