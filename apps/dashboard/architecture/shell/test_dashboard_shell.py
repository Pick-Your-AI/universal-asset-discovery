"""Tests for the tenant-aware dashboard shell (UAD-E15-WP01-T01).

Stdlib-only; runs under the repository's pytest command. No browser, server or
real tenant data is used: every case is a synthetic fixture value.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[4]
for candidate in (HERE, ROOT):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

import dashboard_a11y as a11y  # noqa: E402
import dashboard_routes as routes  # noqa: E402
import dashboard_shell_state as shell  # noqa: E402
from dashboard_security import ShellSecurityError  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-01-architecture-shell.md"
ALL_SCOPES = frozenset(
    {"tenant:read", "catalog:read", "consent:read", "privacy:export"}
)
REQUIRED_GROUPS = frozenset(
    {
        "synthetic",
        "description",
        "tenants",
        "routes",
        "query_states",
        "tenant_switches",
        "boundaries",
        "a11y_mutations",
    }
)


def _fixture():
    document = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert set(document) == REQUIRED_GROUPS
    assert document["synthetic"] is True
    for group in (
        "routes",
        "query_states",
        "tenant_switches",
        "boundaries",
        "a11y_mutations",
    ):
        ids = [case["id"] for case in document[group]]
        assert len(set(ids)) == len(ids), group
    return document


def _tenant(fixture, name):
    return fixture["tenants"][name] if name else None


def _session(
    fixture,
    *,
    tenant="tenant_a",
    authorized=("tenant_a", "tenant_b"),
    scopes=ALL_SCOPES,
):
    return shell.ShellSession(
        tenant_id=fixture["tenants"][tenant],
        authorized_tenants={fixture["tenants"][name] for name in authorized},
        scopes=scopes,
    )


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_route_cases():
    fixture = _fixture()
    for case in fixture["routes"]:
        tenant = _tenant(fixture, case["tenant"])
        expected = case["expected"]
        try:
            match = routes.match_route(case["path"])
        except ShellSecurityError as exc:
            assert expected.get("error") == exc.code, case["id"]
            continue
        assert (match is not None) == expected["matched"], case["id"]
        if match is None:
            continue
        assert match.route.name == expected["route"], case["id"]
        assert match.route.plane.value == expected["plane"], case["id"]
        try:
            routes.route_tenant_context(match.route, tenant)
        except ShellSecurityError as exc:
            assert expected.get("error") == exc.code, case["id"]
        else:
            assert "error" not in expected, case["id"]


def test_plane_badges_are_distinct():
    badges = {}
    for route in routes.ROUTE_SPECS:
        badges.setdefault(route.plane, set()).add(route.badge)
    assert badges[routes.Plane.PRIVATE_USER_DEVICE] == {"Private Tenant Inventory"}
    assert badges[routes.Plane.SHARED_CATALOG] == {"Shared Public Catalog"}


def test_route_templates_carry_no_tenant_or_device_ids():
    for route in routes.ROUTE_SPECS:
        for token in ("tenant_id", "device_id", "serial", "udid", "enrollment"):
            assert token not in route.template, (route.name, token)
        assert "{" not in route.template


def test_query_state_cases():
    fixture = _fixture()
    for case in fixture["query_states"]:
        expected = case["expected"]
        if expected["valid"]:
            state = routes.parse_query_state(case["query"])
            assert state.to_query() == expected["canonical"], case["id"]
        else:
            try:
                routes.parse_query_state(case["query"])
            except ShellSecurityError as exc:
                assert exc.code == expected["error"], case["id"]
            else:
                raise AssertionError(f"{case['id']}: expected ShellSecurityError")


def test_url_state_omits_cursor_and_resets_it():
    state = routes.QueryState(sort="name", cursor="EXAMPLE-CURSOR")
    assert state.to_query() == "sort=name"
    assert state.with_changes(sort="vendor").cursor is None
    assert state.with_changes(cursor="EXAMPLE-NEXT").cursor == "EXAMPLE-NEXT"
    assert state.with_changes(sort="vendor", cursor="EXAMPLE-NEXT").cursor is None


def test_tenant_switch_cases():
    fixture = _fixture()
    for case in fixture["tenant_switches"]:
        operation = case["op"]
        if operation == "swap":
            session = _session(
                fixture, tenant=case["from"], authorized=case["authorized"]
            )
            if case.get("route"):
                session.navigate(case["route"], now_ms=0)
            for tenant_name, entries in case["seed_private"].items():
                for key, value in entries.items():
                    session.cache_put(
                        tenant_id=fixture["tenants"][tenant_name], key=key, value=value
                    )
            for key, value in case["seed_shared"].items():
                session.cache_put_shared(key=key, value=value)
            if case.get("view_items"):
                session.settle(items=tuple(case["view_items"]))
            boundary = session.swap_tenant(fixture["tenants"][case["to"]], now_ms=0)
            expected = case["expected"]
            assert boundary.status == expected["status"], case["id"]
            if "code" in expected:
                assert (
                    boundary.error is not None
                    and boundary.error.code == expected["code"]
                )
            assert (
                list(session.private_cache_tenants) == expected["private_cache_tenants"]
            ), case["id"]
            if "shared_cache_keys" in expected:
                assert (
                    list(session.shared_cache_keys) == expected["shared_cache_keys"]
                ), case["id"]
            if "view_items" in expected:
                assert len(session.view_items) == expected["view_items"], case["id"]
            continue

        session = _session(fixture, tenant=case.get("active", "tenant_a"))
        try:
            if operation == "cache_get":
                session.cache_get(
                    tenant_id=fixture["tenants"][case["target"]], key=case["key"]
                )
            elif operation == "cache_put":
                session.cache_put(
                    tenant_id=fixture["tenants"][case["target"]],
                    key=case["key"],
                    value=case["value"],
                )
            elif operation == "cache_put_shared":
                session.cache_put_shared(key=case["key"], value=case["value"])
            else:
                raise AssertionError(f"unknown tenant switch op {operation!r}")
        except ShellSecurityError as exc:
            assert exc.code == case["expected"]["error"], case["id"]
        else:
            raise AssertionError(f"{case['id']}: expected ShellSecurityError")


def test_boundary_cases():
    fixture = _fixture()
    for case in fixture["boundaries"]:
        session = _session(fixture)
        expected = case["expected"]
        if "elapsed_ms" in case:
            session.navigate("/inventory", now_ms=0)
            boundary = session.tick(case["elapsed_ms"])
        else:
            try:
                boundary = session.settle(
                    items=tuple(case.get("items", [])),
                    http_status=case["http_status"],
                    code=case.get("code"),
                )
            except ShellSecurityError as exc:
                assert exc.code == expected["error"], case["id"]
                continue
        assert boundary.status == expected["status"], case["id"]
        assert (boundary.error.code if boundary.error else None) == expected.get(
            "code"
        ), case["id"]
        assert boundary.announcement["aria_live"] == expected["politeness"], case["id"]
        if "retryable" in expected:
            assert boundary.error is not None
            assert boundary.error.retryable is expected["retryable"], case["id"]
        if "focus" in expected:
            assert boundary.focus == expected["focus"], case["id"]


def test_loading_boundary_and_slow_threshold():
    fixture = _fixture()
    session = _session(fixture)
    boundary = session.navigate("/inventory", now_ms=0)
    assert boundary.status == "loading"
    assert boundary.aria_busy is True
    assert boundary.announcement["aria_live"] == "polite"
    assert session.tick(shell.SLOW_THRESHOLD_MS - 1).status == "loading"
    assert session.tick(shell.SLOW_THRESHOLD_MS).status == "slow"
    assert session.boundary().aria_busy is True
    ready = session.settle(items=({"name": "Example"},))
    assert ready.status == "ready"
    assert ready.aria_busy is False


def test_error_mapping_is_unambiguous():
    for status, code in shell.DEFAULT_STATUS_CODE.items():
        spec = shell.ERROR_CATALOG[code]
        assert spec.http_status == status, (status, code)
    try:
        shell.error_for(403, "UAD_AUTH_UNAUTHENTICATED")
    except ShellSecurityError as exc:
        assert exc.code == "ambiguous_error_mapping"
    else:
        raise AssertionError("expected ambiguous_error_mapping")
    assert shell.error_for(402, None).message == shell.STATUS_FALLBACK_MESSAGE[402]


def test_denied_route_is_fail_closed():
    fixture = _fixture()
    session = _session(fixture, scopes=frozenset({"tenant:read"}))
    boundary = session.navigate("/privacy/exports", now_ms=0)
    assert boundary.status == "denied"
    assert boundary.error is not None
    assert boundary.error.code == "UAD_AUTH_FORBIDDEN"
    assert boundary.announcement["aria_live"] == "assertive"
    assert session.view_items == ()


def test_unknown_route_is_safe_error():
    fixture = _fixture()
    session = _session(fixture)
    boundary = session.navigate("/admin", now_ms=0)
    assert boundary.status == "error"
    assert boundary.error is not None
    assert boundary.error.code == "UAD_RESOURCE_NOT_FOUND"
    assert "tenant" not in boundary.announcement["message"].lower()


def test_a11y_mutations():
    fixture = _fixture()
    for case in fixture["a11y_mutations"]:
        contract = copy.deepcopy(a11y.a11y_contract())
        operation = case["op"]
        if operation == "set":
            target = contract
            for key in case["path"][:-1]:
                target = target[key]
            target[case["path"][-1]] = case["value"]
        elif operation == "remove_landmark":
            contract["landmarks"] = [
                landmark
                for landmark in contract["landmarks"]
                if landmark["role"] != case["value"]
            ]
        elif operation == "remove_live_region":
            contract["live_regions"] = [
                region
                for region in contract["live_regions"]
                if region["role"] != case["value"]
            ]
        elif operation == "remove_criterion":
            contract["wcag_criteria"].remove(case["value"])
        else:
            raise AssertionError(f"unknown a11y op {operation!r}")
        issues = a11y.validate_a11y_contract(contract)
        assert case["expected"] in issues, (case["id"], issues)


def test_default_a11y_contract_is_valid():
    contract = a11y.a11y_contract()
    assert a11y.validate_a11y_contract(contract) == ()
    for status in a11y.STATUS_POLITENESS:
        announcement = a11y.announce(status)
        assert announcement["role"] in {"status", "alert"}
        assert announcement["focus"] in {
            "status-region",
            "alert-region",
            "main-content",
        }


def test_announcements_are_safe():
    fixture = _fixture()
    tenant = fixture["tenants"]["tenant_a"]
    for status in a11y.STATUS_POLITENESS:
        message = a11y.announce(status, "UAD_AUTH_FORBIDDEN")["message"]
        assert tenant not in message
        assert "15941709-aeca-49bd-bad5-7bda6f21a620" not in message
        assert "EXAMPLE-SERIAL" not in message
    assert a11y.announce("denied", "UAD_AUTH_FORBIDDEN")["message"] == (
        shell.ERROR_CATALOG["UAD_AUTH_FORBIDDEN"].default_message
    )
    assert (
        a11y.announce("error", "NOT_A_CODE")["message"]
        == "The request could not be completed."
    )


def test_session_requires_authorized_active_tenant():
    fixture = _fixture()
    try:
        shell.ShellSession(
            tenant_id=fixture["tenants"]["tenant_a"],
            authorized_tenants={fixture["tenants"]["tenant_b"]},
            scopes=ALL_SCOPES,
        )
    except ShellSecurityError as exc:
        assert exc.code == "tenant_not_authorized"
    else:
        raise AssertionError("expected tenant_not_authorized")


def test_document_matches_contract():
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ROUTE TABLE") == routes.render_route_table()
    assert _block(text, "BOUNDARY TABLE") == shell.render_boundary_table()
