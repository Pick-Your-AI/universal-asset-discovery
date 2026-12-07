"""Offline contract tests for UAD-E15-WP03-T01-ST01 (#1113).

Exercises every synthetic case, session journey, and negative control at
``tests/fixtures/uad/e15/devices/inventory/`` against the parent T01 module
(``apps/dashboard/devices/inventory/e15_wp03_render_a_sortable_device_inventory_with_scope_an_model.py``
and ``..._routes.py``), covering two-source provenance, cross-tenant
navigation, empty filters vs empty tenant vs unknown coverage, and stale
cursor fail-closed handling and recovery. Python 3.12+ stdlib only, 100%
offline, synthetic data only.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.inventory import (  # noqa: E402
    e15_wp03_render_a_sortable_device_inventory_with_scope_an_model as model,
    e15_wp03_render_a_sortable_device_inventory_with_scope_an_routes as routes,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "devices" / "inventory"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-03-devices-inventory.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "devices" / "inventory" / "fixtures.json"

CASES_DATA = model.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
ROUTE_CASES = CASES_DATA["route_cases"]
CASES = CASES_DATA["cases"]
SESSION_CASES = CASES_DATA["session_cases"]
CONTROLS = CONTROLS_DATA["controls"]

ALL_SCOPES = frozenset({"tenant:read"})
REQUIRED_CATEGORIES = frozenset(
    {
        "two_sources",
        "cross_tenant_navigation",
        "empty_filters",
        "stale_cursor",
    }
)


def _secret() -> bytes:
    return CASES_DATA["cursor_secret"].encode("utf-8")


def _row_by_name(document: dict, name: str) -> dict:
    return next(
        row for row in document["content"]["items"] if row["display_name"] == name
    )


def _collect_nested_keys(value: object) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            found.add(str(key))
            found.update(_collect_nested_keys(item))
    elif isinstance(value, list):
        for item in value:
            found.update(_collect_nested_keys(item))
    return found


def _render_tenant(
    tenant_key: str,
    *,
    patch: list | None = None,
    query: dict | None = None,
    scopes: frozenset[str] = ALL_SCOPES,
    cursor: str | None = None,
    now: int | None = None,
    cursor_ttl_seconds: int | None = None,
    cursor_secret: bytes | None = None,
) -> dict:
    payload = copy.deepcopy(CASES_DATA["payloads"][tenant_key])
    if patch:
        payload = model.apply_patch(payload, patch)
    state = routes.InventoryQueryState().with_changes(**(query or {}))
    return model.render_device_inventory(
        payload,
        current_tenant_id=CASES_DATA["tenants"][tenant_key],
        scopes=scopes,
        query_state=state,
        cursor=cursor,
        cursor_secret=cursor_secret or _secret(),
        now=CASES_DATA["now"] if now is None else now,
        cursor_ttl_seconds=(
            CASES_DATA["cursor_ttl_seconds"]
            if cursor_ttl_seconds is None
            else cursor_ttl_seconds
        ),
    )


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1113
        assert payload["work_item"] == "UAD-E15-WP03-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E15-WP03-T01"
        assert payload["contract_version"] == "1.0.0"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert all(case.get("synthetic") is True for case in ROUTE_CASES)
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(case.get("synthetic") is True for case in SESSION_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)

    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({case["id"] for case in SESSION_CASES}) == len(SESSION_CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    case_categories = {case["category"] for case in [*CASES, *SESSION_CASES]}
    control_categories = {ctrl["category"] for ctrl in CONTROLS}
    assert REQUIRED_CATEGORIES <= case_categories
    assert REQUIRED_CATEGORIES <= control_categories


@pytest.mark.parametrize("route_case", ROUTE_CASES, ids=[c["id"] for c in ROUTE_CASES])
def test_inventory_route_cases(route_case: dict) -> None:
    expected = route_case["expected"]
    path, state = routes.parse_inventory_url(route_case["url"])
    assert path == routes.INVENTORY_PATH
    assert state.sort == expected["sort"]
    assert state.order == expected["order"]
    assert state.page_size == expected["page_size"]
    assert "cursor=" not in state.to_query()


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_inventory_fixture_cases(case: dict) -> None:
    doc = _render_tenant(
        case["tenant"],
        patch=case["patch"],
        query=case["query"],
    )
    expected = case["expected"]

    assert doc["access"]["status"] == expected["access"]
    assert doc["content"]["state"] == expected["state"]
    items = doc["content"]["items"]
    assert len(items) == expected["count"]

    if "empty_reason" in expected:
        assert doc["content"]["empty_reason"] == expected["empty_reason"]
    if "can_clear_filters" in expected:
        assert doc["content"]["can_clear_filters"] is expected["can_clear_filters"]
    if "filters_active" in expected:
        assert doc["content"]["query"]["filters_active"] is expected["filters_active"]
    if "multi_source_count" in expected:
        assert doc["content"]["summary"]["multi_source_count"] == expected["multi_source_count"]
    if "managed_count" in expected:
        assert doc["content"]["summary"]["managed_count"] == expected["managed_count"]
    if "unmanaged_count" in expected:
        assert doc["content"]["summary"]["unmanaged_count"] == expected["unmanaged_count"]
    if "unknown_management_count" in expected:
        assert (
            doc["content"]["summary"]["unknown_management_count"]
            == expected["unknown_management_count"]
        )
    if "first" in expected:
        assert items[0]["display_name"] == expected["first"]
    if "last" in expected:
        assert items[-1]["display_name"] == expected["last"]
    if "names" in expected:
        assert [row["display_name"] for row in items] == expected["names"]
    if "selection_keys" in expected:
        for name, expected_key in expected["selection_keys"].items():
            assert _row_by_name(doc, name)["selection_key"] == expected_key
    if "stale_sources" in expected:
        stale = [
            src["source"]
            for src in doc["content"]["sources"]
            if src["freshness"] == "stale"
        ]
        assert stale == expected["stale_sources"]
    if "caveat_codes" in expected:
        codes = {c["code"] for c in doc["content"]["caveats"]}
        assert set(expected["caveat_codes"]) <= codes
    if "row_checks" in expected:
        for name, checks in expected["row_checks"].items():
            row = _row_by_name(doc, name)
            if "provenance_status" in checks:
                assert row["provenance_status"] == checks["provenance_status"]
            if "sources" in checks:
                assert row["provenance_hint"]["sources"] == checks["sources"]
            if "os_version" in checks:
                assert row["os_version"] == checks["os_version"]
            if "conflicting_fields" in checks:
                assert row["provenance_hint"]["conflicting_fields"] == checks["conflicting_fields"]
            if "unverified_fields" in checks:
                assert row["provenance_hint"]["unverified_fields"] == checks["unverified_fields"]
            if "management_status" in checks:
                assert row["management_status"] == checks["management_status"]
            if "observation_status" in checks:
                assert row["observation_status"] == checks["observation_status"]


@pytest.mark.parametrize("session_case", SESSION_CASES, ids=[c["id"] for c in SESSION_CASES])
def test_inventory_session_cases(session_case: dict) -> None:
    case_id = session_case["id"]
    now = CASES_DATA["now"]

    if case_id == "session-pagination-selection-and-empty-filters":
        tenant_key = session_case["tenant"]
        tenant_id = CASES_DATA["tenants"][tenant_key]
        payload = CASES_DATA["payloads"][tenant_key]
        session = model.InventorySession(
            tenant_id=tenant_id,
            authorized_tenants={tenant_id},
            scopes=ALL_SCOPES,
            cursor_secret=_secret(),
            cursor_ttl_seconds=CASES_DATA["cursor_ttl_seconds"],
        )

        page1 = session.update_query(payload, now=now, page_size=session_case["page_size"])
        selected_key = _row_by_name(page1, session_case["selected_device_name"])["selection_key"]
        selected_doc = session.select_device(selected_key, payload, now=now)
        assert selected_doc["content"]["selection"]["status"] == "preserved"
        assert selected_doc["content"]["selection"]["visible_on_page"] is True

        pages = [[row["display_name"] for row in page1["content"]["items"]]]
        while session.last_document["content"]["pagination"]["has_more"]:
            nxt = session.next_page(payload, now=now)
            pages.append([row["display_name"] for row in nxt["content"]["items"]])
            assert nxt["content"]["selection"]["selection_key"] == selected_key
            assert nxt["content"]["selection"]["status"] == "preserved_off_page"
            assert nxt["content"]["selection"]["visible_on_page"] is False
        assert pages == session_case["expected_pages"]

        cursor_before = session.query_state.cursor
        session.query_state = session.query_state.with_changes(page_size=session_case["page_size"])
        assert session.query_state.cursor == cursor_before

        searched = session.update_query(payload, now=now, q=session_case["search_query"])
        assert session.query_state.cursor is None
        assert searched["content"]["selection"]["status"] == "preserved"
        assert searched["content"]["selection"]["selection_key"] == selected_key

        excluded = session.update_query(
            payload, now=now, q=None, filter=session_case["excluding_filter"]
        )
        assert excluded["content"]["selection"]["status"] == "filtered_out"
        assert excluded["content"]["selection"]["selection_key"] is None
        assert excluded["content"]["selection"]["previous_selection_key"] == selected_key

        empty_doc = session.update_query(payload, now=now, filter=session_case["empty_filter"])
        assert empty_doc["content"]["state"] == "empty"
        assert empty_doc["content"]["empty_reason"] == "no_matching_devices"
        assert empty_doc["content"]["can_clear_filters"] is True

        cleared = session.clear_filters(payload, now=now)
        assert cleared["content"]["query"]["filters_active"] is False
        assert cleared["content"]["summary"]["total_matching"] == session_case["expected_total_after_clear"]
        assert cleared["content"]["selection"]["status"] == "preserved"
        assert cleared["content"]["selection"]["selection_key"] == selected_key

    elif case_id == "session-cross-tenant-navigation-purge":
        init_key = session_case["initial_tenant"]
        target_key = session_case["target_tenant"]
        unauth_key = session_case["unauthorized_tenant"]
        init_id = CASES_DATA["tenants"][init_key]
        target_id = CASES_DATA["tenants"][target_key]
        unauth_id = CASES_DATA["tenants"][unauth_key]
        authorized = {CASES_DATA["tenants"][k] for k in session_case["authorized_tenants"]}

        session = model.InventorySession(
            tenant_id=init_id,
            authorized_tenants=authorized,
            scopes=ALL_SCOPES,
            cursor_secret=_secret(),
        )
        page1 = session.update_query(
            CASES_DATA["payloads"][init_key], now=now, page_size=session_case["page_size"]
        )
        first_key = page1["content"]["items"][0]["selection_key"]
        session.select_device(first_key, CASES_DATA["payloads"][init_key], now=now)
        session.next_page(CASES_DATA["payloads"][init_key], now=now)
        assert session.private_cache_tenants == (init_id,)
        assert session.query_state.cursor is not None
        assert session.query_state.selected_key == first_key

        doc_target = session.switch_tenant(
            target_id, CASES_DATA["payloads"][target_key], now=now
        )
        assert doc_target["access"]["status"] == "authorized"
        assert session.private_cache_tenants == (target_id,)
        assert session.query_state.cursor is None
        assert session.query_state.selected_key is None
        assert doc_target["content"]["selection"]["status"] == "cleared_tenant_switch"
        shared_row = _row_by_name(doc_target, session_case["shared_display_name"])
        assert shared_row["selection_key"] == session_case["expected_target_selection_key"]

        serialized_target = json.dumps(doc_target)
        assert first_key not in serialized_target
        assert init_id not in serialized_target
        assert target_id not in serialized_target

        payload_unauth = copy.deepcopy(CASES_DATA["payloads"][target_key])
        payload_unauth["tenant_id"] = unauth_id
        payload_unauth["membership"] = {"status": "active", "tenant_id": unauth_id}
        doc_unauth = session.switch_tenant(unauth_id, payload_unauth, now=now)
        assert doc_unauth["access"]["status"] == "denied"
        assert doc_unauth["content"]["state"] == "denied"
        assert doc_unauth["content"]["items"] == []
        assert session.private_cache_tenants == ()
        serialized_unauth = json.dumps(doc_unauth)
        assert target_id not in serialized_unauth
        assert unauth_id not in serialized_unauth

    elif case_id == "session-stale-cursor-recovery":
        tenant_key = session_case["tenant"]
        tenant_id = CASES_DATA["tenants"][tenant_key]
        payload = CASES_DATA["payloads"][tenant_key]
        ttl = CASES_DATA["cursor_ttl_seconds"]

        session = model.InventorySession(
            tenant_id=tenant_id,
            authorized_tenants={tenant_id},
            scopes=ALL_SCOPES,
            cursor_secret=_secret(),
            cursor_ttl_seconds=ttl,
        )
        page1 = session.update_query(payload, now=now, page_size=session_case["page_size"])
        sel_key = _row_by_name(page1, session_case["selected_device_name"])["selection_key"]
        session.select_device(sel_key, payload, now=now)
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None

        stale_now = now + session_case["ttl_overrun_seconds"]
        session.query_state = session.query_state.with_changes(cursor=cursor)
        stale_doc = session.render(payload, now=stale_now)
        assert stale_doc["content"]["state"] == "error"
        assert stale_doc["content"]["items"] == []
        assert stale_doc["content"]["cursor_error"]["code"] == session_case["expected_error_code"]
        assert stale_doc["content"]["cursor_error"]["recoverable"] is True
        assert stale_doc["content"]["cursor_error"]["reset_to_first_page"] is True
        assert stale_doc["content"]["cursor_error"]["aria"]["aria_live"] == "assertive"
        assert stale_doc["content"]["selection"]["selection_key"] == sel_key

        recovered = session.reset_stale_cursor(payload, now=stale_now)
        assert recovered["content"]["state"] == "ready"
        assert [row["display_name"] for row in recovered["content"]["items"]] == (
            session_case["expected_recovered_names"]
        )
    else:
        pytest.fail(f"Unsupported session case {case_id!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_inventory_negative_controls(control: dict) -> None:
    expected = control["expected"]
    assert expected["must_deny"] is True
    op = control["operation"]

    if op == "stale_cursor_rejected":
        page1 = _render_tenant(
            control["tenant"],
            query={"page_size": control["page_size"]},
            cursor_ttl_seconds=control["cursor_ttl_seconds"],
        )
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None
        stale_doc = _render_tenant(
            control["tenant"],
            query={"page_size": control["page_size"]},
            cursor=cursor,
            now=CASES_DATA["now"] + control["ttl_overrun_seconds"],
            cursor_ttl_seconds=control["cursor_ttl_seconds"],
        )
        assert stale_doc["content"]["state"] == expected["state"]
        assert stale_doc["content"]["items"] == expected["items"]
        assert stale_doc["content"]["cursor_error"]["code"] == expected["code"]
        assert stale_doc["content"]["cursor_error"]["recoverable"] is expected["recoverable"]
        assert (
            stale_doc["content"]["cursor_error"]["reset_to_first_page"]
            is expected["reset_to_first_page"]
        )
        assert stale_doc["content"]["cursor_error"]["aria"]["aria_live"] == expected["aria_live"]

    elif op == "query_mismatch_cursor_rejected":
        page1 = _render_tenant(control["tenant"], query={"page_size": control["page_size"]})
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None
        for bad_query in control["mismatched_queries"]:
            doc = _render_tenant(control["tenant"], query=bad_query, cursor=cursor)
            assert doc["content"]["state"] == expected["state"]
            assert doc["content"]["items"] == expected["items"]
            assert doc["content"]["cursor_error"]["code"] == expected["code"]
            assert doc["content"]["cursor_error"]["recoverable"] is expected["recoverable"]

    elif op == "tampered_cursor_rejected":
        page1 = _render_tenant(control["tenant"], query={"page_size": control["page_size"]})
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None
        payload_b64, sig_b64 = cursor.split(".")
        tampered_sig = f"{payload_b64}.{'A' if sig_b64[0] != 'A' else 'B'}{sig_b64[1:]}"
        tampered_payload = f"{'A' if payload_b64[0] != 'A' else 'B'}{payload_b64[1:]}.{sig_b64}"

        for bad_cursor in [*control["malformed_cursors"], tampered_sig, tampered_payload]:
            doc = _render_tenant(
                control["tenant"],
                query={"page_size": control["page_size"]},
                cursor=bad_cursor,
            )
            assert doc["content"]["state"] == expected["state"]
            assert doc["content"]["items"] == expected["items"]
            assert doc["content"]["cursor_error"]["code"] == expected["code"]
            assert doc["content"]["cursor_error"]["recoverable"] is expected["recoverable"]
            assert doc["content"]["selection"]["status"] == expected["selection_status"]

        wrong_doc = _render_tenant(
            control["tenant"],
            query={"page_size": control["page_size"]},
            cursor=cursor,
            cursor_secret=control["wrong_secret"].encode("utf-8"),
        )
        assert wrong_doc["content"]["state"] == expected["state"]
        assert wrong_doc["content"]["items"] == expected["items"]
        assert wrong_doc["content"]["cursor_error"]["code"] == expected["code"]

    elif op == "cross_tenant_cursor_rejected":
        page1 = _render_tenant(
            control["source_tenant"], query={"page_size": control["page_size"]}
        )
        cursor = page1["content"]["pagination"]["next_cursor"]
        assert cursor is not None
        doc = _render_tenant(
            control["target_tenant"],
            query={"page_size": control["page_size"]},
            cursor=cursor,
        )
        assert doc["content"]["state"] == expected["state"]
        assert doc["content"]["items"] == expected["items"]
        assert doc["content"]["cursor_error"]["code"] == expected["code"]
        assert doc["content"]["cursor_error"]["recoverable"] is expected["recoverable"]
        assert doc["content"]["selection"]["status"] == expected["selection_status"]

    elif op == "cross_tenant_record_rejected":
        with pytest.raises(routes.DeviceInventorySecurityError) as exc_info:
            _render_tenant(control["tenant"], patch=control["patch"])
        assert exc_info.value.code == expected["code"]

    elif op == "access_denied_variants":
        for variant in control["variants"]:
            doc = _render_tenant(
                control["tenant"],
                patch=variant["patch"],
                scopes=frozenset(variant["scopes"]),
            )
            assert doc["access"]["status"] == expected["access"], variant["id"]
            assert doc["access"]["code"] == variant["expected_code"], variant["id"]
            assert doc["content"]["state"] == expected["state"], variant["id"]
            assert doc["content"]["items"] == expected["items"], variant["id"]

    elif op == "conflicting_non_coercion":
        doc = _render_tenant(control["tenant"])
        row = _row_by_name(doc, control["device_name"])
        fact = row["facts"][control["field"]]
        assert row["provenance_status"] == expected["provenance_status"]
        assert fact["status"] == expected["field_status"]
        assert fact["display_value"] is expected["display_value"]
        assert row[control["field"]] is expected["display_value"]
        assert fact["display_value"] not in expected["forbidden_coerced_values"]
        assert {v["source"]: v["value"] for v in fact["values"]} == expected["source_values"]

    elif op == "unsafe_urls_rejected":
        for item in control["urls"]:
            with pytest.raises(routes.DeviceInventoryContractError) as exc_info:
                routes.parse_inventory_url(item["url"])
            assert exc_info.value.code == item["code"], item["url"]

    elif op == "malformed_payloads_rejected":
        for patch in control["patches"]:
            with pytest.raises(routes.DeviceInventoryContractError):
                _render_tenant(control["tenant"], patch=patch)
        with tempfile.TemporaryDirectory() as directory:
            bad_path = Path(directory) / "non-synthetic.json"
            bad_path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
            with pytest.raises(model.DeviceInventoryModelError) as exc_info:
                model.load_fixture(bad_path)
            assert exc_info.value.code == expected["non_synthetic_fixture_error"]

    elif op == "passive_only_and_private_output_guard":
        forbidden_actions = set(expected["forbidden_action_keys"])
        all_tenant_ids = set(CASES_DATA["tenants"].values())
        for tenant_key in control["tenants"]:
            doc = _render_tenant(tenant_key)
            assert doc["capabilities"] == expected["capabilities"]
            assert shell_security.find_private_keys(doc) == []
            assert _collect_nested_keys(doc).isdisjoint(forbidden_actions)
            serialized = json.dumps(doc)
            for tid in all_tenant_ids:
                assert tid not in serialized
            for device in CASES_DATA["payloads"][tenant_key]["devices"]:
                assert device["device_id"] not in serialized
    else:
        pytest.fail(f"Unsupported control operation {op!r}")


def test_parent_t01_fixture_compatibility() -> None:
    parent_fixture = model.load_fixture(PARENT_FIXTURE_PATH)
    for case in parent_fixture["cases"]:
        tenant_key = case["tenant"]
        tenant_id = parent_fixture["tenants"][tenant_key]
        payload = model.apply_patch(
            copy.deepcopy(parent_fixture["payloads"][tenant_key]), case["patch"]
        )
        state = routes.InventoryQueryState().with_changes(**case.get("query", {}))
        expected = case["expected"]

        if "security_error" in expected:
            with pytest.raises(routes.DeviceInventorySecurityError) as exc_info:
                model.render_device_inventory(
                    payload,
                    current_tenant_id=tenant_id,
                    scopes=ALL_SCOPES,
                    query_state=state,
                    cursor_secret=_secret(),
                    now=parent_fixture["now"],
                )
            assert exc_info.value.code == expected["security_error"]
            continue

        doc = model.render_device_inventory(
            payload,
            current_tenant_id=tenant_id,
            scopes=ALL_SCOPES,
            query_state=state,
            cursor_secret=_secret(),
            now=parent_fixture["now"],
        )
        assert doc["access"]["status"] == expected["access"]
        assert doc["content"]["state"] == expected["state"]
        if "count" in expected:
            assert len(doc["content"]["items"]) == expected["count"]
        if "first" in expected:
            assert doc["content"]["items"][0]["display_name"] == expected["first"]
        if "last" in expected:
            assert doc["content"]["items"][-1]["display_name"] == expected["last"]
        if "empty_reason" in expected:
            assert doc["content"]["empty_reason"] == expected["empty_reason"]
