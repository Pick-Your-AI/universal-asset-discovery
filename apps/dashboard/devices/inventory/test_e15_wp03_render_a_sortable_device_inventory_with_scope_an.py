"""Tests for the sortable device inventory view (UAD-E15-WP03-T01 / #1088).

Stdlib-only; runs offline with synthetic fixtures. Covers two-source provenance,
explicit unmanaged/unknown status, sorting/search/filter invariants, cursor
binding and stale/tampered/cross-tenant cursor rejection, selection preservation,
empty filters vs empty tenant vs unknown coverage, cross-tenant navigation, URL
safety, passive-only boundary, WCAG 2.2 AA semantics, and contract doc sync.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.inventory import (  # noqa: E402
    e15_wp03_render_a_sortable_device_inventory_with_scope_an_model as model,
    e15_wp03_render_a_sortable_device_inventory_with_scope_an_routes as routes,
)

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-03-devices-inventory.md"
ALL_SCOPES = frozenset({"tenant:read"})
SYNTHETIC_CURSOR_SECRET = b"synthetic-test-inventory-cursor-secret-01"


def _fixture() -> dict:
    return model.load_fixture(FIXTURE_PATH)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _row_by_name(document: dict, name: str) -> dict:
    return next(
        row for row in document["content"]["items"] if row["display_name"] == name
    )


def test_route_cases_from_fixture():
    fixture = _fixture()
    for case in fixture["route_cases"]:
        expected = case["expected"]
        if expected["valid"]:
            path, state = routes.parse_inventory_url(case["url"])
            assert path == routes.INVENTORY_PATH, case["id"]
            assert state.sort == expected["sort"], case["id"]
            assert state.order == expected["order"], case["id"]
            assert state.page_size == expected["page_size"], case["id"]
            assert "cursor=" not in state.to_query(), case["id"]
        else:
            try:
                routes.parse_inventory_url(case["url"])
            except routes.DeviceInventoryContractError as exc:
                assert exc.code == expected["error"], (case["id"], exc.code)
            else:
                raise AssertionError(f"expected error for {case['id']}")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        tenant_key = case["tenant"]
        tenant_id = fixture["tenants"][tenant_key]
        payload = model.apply_patch(
            copy.deepcopy(fixture["payloads"][tenant_key]), case["patch"]
        )
        query_kwargs = case.get("query", {})
        state = routes.InventoryQueryState().with_changes(**query_kwargs)
        expected = case["expected"]

        if "security_error" in expected:
            try:
                model.render_device_inventory(
                    payload,
                    current_tenant_id=tenant_id,
                    scopes=ALL_SCOPES,
                    query_state=state,
                    cursor_secret=SYNTHETIC_CURSOR_SECRET,
                    now=fixture["now"],
                )
            except routes.DeviceInventorySecurityError as exc:
                assert exc.code == expected["security_error"], case["id"]
            else:
                raise AssertionError(f"expected security error for {case['id']}")
            continue

        doc = model.render_device_inventory(
            payload,
            current_tenant_id=tenant_id,
            scopes=ALL_SCOPES,
            query_state=state,
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
            now=fixture["now"],
        )
        assert doc["access"]["status"] == expected["access"], case["id"]
        assert doc["content"]["state"] == expected["state"], case["id"]
        if "count" in expected:
            assert len(doc["content"]["items"]) == expected["count"], case["id"]
        if "multi_source_count" in expected:
            assert (
                doc["content"]["summary"]["multi_source_count"]
                == expected["multi_source_count"]
            ), case["id"]
        if "first" in expected:
            assert doc["content"]["items"][0]["display_name"] == expected["first"]
        if "last" in expected:
            assert doc["content"]["items"][-1]["display_name"] == expected["last"]
        if "empty_reason" in expected:
            assert doc["content"]["empty_reason"] == expected["empty_reason"]


def test_two_sources_provenance_and_non_coercion():
    fixture = _fixture()
    doc = model.render_device_inventory(
        fixture["payloads"]["tenant_a"],
        current_tenant_id=fixture["tenants"]["tenant_a"],
        scopes=ALL_SCOPES,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )

    alpha = _row_by_name(doc, "Example Alpha Laptop")
    assert alpha["provenance_status"] == "verified"
    assert alpha["provenance_hint"]["sources"] == ["fleet", "osquery"]
    assert alpha["provenance_hint"]["multi_source"] is True
    assert alpha["provenance_hint"]["lineage_preserved"] is True
    assert alpha["facts"]["os_version"]["display_value"] == "26.0"
    assert len(alpha["facts"]["os_version"]["values"]) == 2

    beta = _row_by_name(doc, "Example Beta Workstation")
    assert beta["provenance_status"] == "conflicting"
    assert beta["provenance_hint"]["sources"] == ["fleet", "osquery"]
    assert beta["provenance_hint"]["conflicting_fields"] == ["os_version"]
    assert beta["os_version"] is None
    assert beta["facts"]["os_version"]["status"] == "conflicting"
    assert beta["facts"]["os_version"]["display_value"] is None
    assert {v["source"]: v["value"] for v in beta["facts"]["os_version"]["values"]} == {
        "fleet": "26.0",
        "osquery": "25.4",
    }

    gamma = _row_by_name(doc, "Example Gamma Linux")
    assert gamma["provenance_status"] == "unverified"
    assert gamma["provenance_hint"]["unverified_fields"] == ["model"]
    assert gamma["facts"]["model"]["status"] == "unverified"
    assert gamma["facts"]["model"]["display_value"] == "ExampleTower-T1"


def test_explicit_unmanaged_unknown_and_passive_scope_hints():
    fixture = _fixture()
    doc = model.render_device_inventory(
        fixture["payloads"]["tenant_a"],
        current_tenant_id=fixture["tenants"]["tenant_a"],
        scopes=ALL_SCOPES,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )

    gamma = _row_by_name(doc, "Example Gamma Linux")
    assert gamma["management_status"] == "unmanaged"
    assert gamma["scope_hint"]["management_badge"] == "Unmanaged"
    assert gamma["scope_hint"]["passive_only"] is True
    assert gamma["scope_hint"]["compute_opt_in"] == "not_opted_in"
    assert gamma["scope_hint"]["compute_opt_in_required"] is True
    assert any(c["code"] == "unmanaged_device" for c in gamma["caveats"])

    delta = _row_by_name(doc, "Example Delta Node")
    assert delta["management_status"] == "unknown"
    assert delta["scope_hint"]["management_badge"] == "Unknown management"
    assert delta["observation_status"] == "unobserved"
    assert delta["scope_hint"]["observation_badge"] == "Unobserved"
    assert delta["revision"]["status"] == "unknown"
    assert any(c["code"] == "unknown_management_status" for c in delta["caveats"])
    assert any(c["code"] == "unobserved_device" for c in delta["caveats"])

    epsilon = _row_by_name(doc, "Example Epsilon Server")
    assert epsilon["observation_status"] == "offline"
    assert epsilon["facts"]["os_version"]["status"] == "unsupported"
    assert epsilon["os_version"] is None


def test_sorting_all_columns_with_nulls_last():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    payload = fixture["payloads"]["tenant_a"]

    for field in routes.CANONICAL_SORT_FIELDS:
        for order in ("asc", "desc"):
            state = routes.InventoryQueryState(sort=field, order=order)
            doc = model.render_device_inventory(
                payload,
                current_tenant_id=tenant_a,
                scopes=ALL_SCOPES,
                query_state=state,
                cursor_secret=SYNTHETIC_CURSOR_SECRET,
                now=fixture["now"],
            )
            items = doc["content"]["items"]
            assert len(items) == 5
            present = [r for r in items if r.get(field) is not None]
            missing = [r for r in items if r.get(field) is None]
            assert items == present + missing, (field, order)
            active_col = next(c for c in doc["content"]["columns"] if c["field"] == field)
            assert active_col["aria_sort"] == (
                "ascending" if order == "asc" else "descending"
            )


def test_search_filter_preserve_cursor_and_selection():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    payload = fixture["payloads"]["tenant_a"]

    session = model.InventorySession(
        tenant_id=tenant_a,
        authorized_tenants={tenant_a},
        scopes=ALL_SCOPES,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
    )
    # Page 1 with page_size=2
    page1 = session.update_query(payload, now=fixture["now"], page_size=2)
    assert [r["display_name"] for r in page1["content"]["items"]] == [
        "Example Alpha Laptop",
        "Example Beta Workstation",
    ]
    assert page1["content"]["pagination"]["has_more"] is True
    assert "cursor=" not in page1["route"]["query"]

    # Select Alpha on page 1
    alpha_key = page1["content"]["items"][0]["selection_key"]
    selected = session.select_device(alpha_key, payload, now=fixture["now"])
    assert selected["content"]["selection"]["status"] == "preserved"
    assert selected["content"]["selection"]["visible_on_page"] is True

    # Paging to page 2 preserves selection_key (off-page) and does not skip/duplicate
    page2 = session.next_page(payload, now=fixture["now"])
    assert [r["display_name"] for r in page2["content"]["items"]] == [
        "Example Delta Node",
        "Example Epsilon Server",
    ]
    assert page2["content"]["selection"]["status"] == "preserved_off_page"
    assert page2["content"]["selection"]["selection_key"] == alpha_key
    assert page2["content"]["selection"]["visible_on_page"] is False

    # Page 3 yields final device
    page3 = session.next_page(payload, now=fixture["now"])
    assert [r["display_name"] for r in page3["content"]["items"]] == [
        "Example Gamma Linux"
    ]
    assert page3["content"]["pagination"]["has_more"] is False

    # Idempotent update (same query) keeps cursor; changing q resets cursor and keeps selection if matched
    cursor_before = session.query_state.cursor
    assert cursor_before is not None
    session.query_state = session.query_state.with_changes(page_size=2)
    assert session.query_state.cursor == cursor_before

    searched = session.update_query(payload, now=fixture["now"], q="Alpha")
    assert session.query_state.cursor is None
    assert searched["content"]["pagination"]["cursor_present"] is False
    assert [r["display_name"] for r in searched["content"]["items"]] == [
        "Example Alpha Laptop"
    ]
    assert searched["content"]["selection"]["status"] == "preserved"
    assert searched["content"]["selection"]["selection_key"] == alpha_key

    # Filter excluding selected device marks selection filtered_out (never silently picks another)
    filtered = session.update_query(
        payload, now=fixture["now"], q=None, filter="management:unmanaged"
    )
    assert filtered["content"]["selection"]["status"] == "filtered_out"
    assert filtered["content"]["selection"]["selection_key"] is None
    assert filtered["content"]["selection"]["previous_selection_key"] == alpha_key

    # Clearing filters (empty filters) restores all 5 matching devices, resets cursor and preserves selection
    cleared = session.clear_filters(payload, now=fixture["now"])
    assert cleared["content"]["query"]["filters_active"] is False
    assert cleared["content"]["summary"]["total_matching"] == 5
    assert len(cleared["content"]["items"]) == 2
    assert cleared["content"]["selection"]["status"] == "preserved"
    assert cleared["content"]["selection"]["selection_key"] == alpha_key


def test_empty_filters_and_empty_vs_unknown_coverage():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    payload = fixture["payloads"]["tenant_a"]

    # Blank search normalizes to None (empty filters -> all rows)
    state_blank = routes.InventoryQueryState().with_changes(q="   ", filter="")
    assert state_blank.q is None
    assert state_blank.filters == ()
    assert state_blank.filters_active is False
    doc_all = model.render_device_inventory(
        payload,
        current_tenant_id=tenant_a,
        scopes=ALL_SCOPES,
        query_state=state_blank,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )
    assert len(doc_all["content"]["items"]) == 5

    # Active filter matching zero rows -> empty_reason="no_matching_devices", can_clear_filters=True
    state_no_match = routes.InventoryQueryState().with_changes(
        filter="platform:macos,management:unmanaged"
    )
    doc_empty_filter = model.render_device_inventory(
        payload,
        current_tenant_id=tenant_a,
        scopes=ALL_SCOPES,
        query_state=state_no_match,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )
    assert doc_empty_filter["content"]["state"] == "empty"
    assert doc_empty_filter["content"]["empty_reason"] == "no_matching_devices"
    assert doc_empty_filter["content"]["can_clear_filters"] is True
    assert doc_empty_filter["content"]["summary"]["implied_full_inventory"] is False

    # Zero devices with unknown refresh time -> state="unknown", not "empty"
    unknown_refresh = model.apply_patch(
        payload, [["devices", []], ["sources", "fleet", "refreshed_at", None]]
    )
    doc_unknown = model.render_device_inventory(
        unknown_refresh,
        current_tenant_id=tenant_a,
        scopes=ALL_SCOPES,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )
    assert doc_unknown["content"]["state"] == "unknown"
    assert doc_unknown["content"]["empty_reason"] == "coverage_unknown"


def test_stale_tampered_mismatched_and_cross_tenant_cursors_fail_closed():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    payload_a = fixture["payloads"]["tenant_a"]
    payload_b = fixture["payloads"]["tenant_b"]

    session = model.InventorySession(
        tenant_id=tenant_a,
        authorized_tenants={tenant_a, tenant_b},
        scopes=ALL_SCOPES,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        cursor_ttl_seconds=60,
    )
    page1 = session.update_query(payload_a, now=fixture["now"], page_size=2)
    alpha_key = page1["content"]["items"][0]["selection_key"]
    session.select_device(alpha_key, payload_a, now=fixture["now"])
    valid_cursor = page1["content"]["pagination"]["next_cursor"]
    assert valid_cursor is not None

    # 1. Stale (expired) cursor -> zero rows leaked, recoverable=True, query preserved
    stale_doc = model.render_device_inventory(
        payload_a,
        current_tenant_id=tenant_a,
        scopes=ALL_SCOPES,
        query_state=session.query_state.with_changes(cursor=valid_cursor),
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"] + 61,
        cursor_ttl_seconds=60,
    )
    assert stale_doc["content"]["state"] == "error"
    assert stale_doc["content"]["items"] == []
    assert stale_doc["content"]["cursor_error"]["code"] == "stale_cursor"
    assert stale_doc["content"]["cursor_error"]["recoverable"] is True
    assert stale_doc["content"]["cursor_error"]["aria"]["aria_live"] == "assertive"
    assert stale_doc["content"]["query"]["page_size"] == 2
    assert stale_doc["content"]["selection"]["selection_key"] == alpha_key

    # Recovery resets cursor to page 1 cleanly
    session.query_state = session.query_state.with_changes(cursor=valid_cursor)
    recovered = session.reset_stale_cursor(payload_a, now=fixture["now"] + 61)
    assert recovered["content"]["state"] == "ready"
    assert len(recovered["content"]["items"]) == 2

    # 2. Query-mismatched cursor (cursor for sort=display_name passed to sort=platform)
    mismatch_doc = model.render_device_inventory(
        payload_a,
        current_tenant_id=tenant_a,
        scopes=ALL_SCOPES,
        query_state=routes.InventoryQueryState(sort="platform", page_size=2),
        cursor=valid_cursor,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )
    assert mismatch_doc["content"]["state"] == "error"
    assert mismatch_doc["content"]["items"] == []
    assert mismatch_doc["content"]["cursor_error"]["code"] == "query_mismatch_cursor"

    # 3. Tampered cursor -> zero rows leaked
    tampered = valid_cursor[:-4] + ("AAAA" if not valid_cursor.endswith("AAAA") else "BBBB")
    tampered_doc = model.render_device_inventory(
        payload_a,
        current_tenant_id=tenant_a,
        scopes=ALL_SCOPES,
        query_state=routes.InventoryQueryState(page_size=2),
        cursor=tampered,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )
    assert tampered_doc["content"]["state"] == "error"
    assert tampered_doc["content"]["items"] == []
    assert tampered_doc["content"]["cursor_error"]["code"] == "invalid_cursor"

    # 4. Cross-tenant cursor (Tenant A cursor presented against Tenant B) -> zero rows, non-recoverable
    cross_doc = model.render_device_inventory(
        payload_b,
        current_tenant_id=tenant_b,
        scopes=ALL_SCOPES,
        query_state=routes.InventoryQueryState(page_size=2),
        cursor=valid_cursor,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )
    assert cross_doc["content"]["state"] == "error"
    assert cross_doc["content"]["items"] == []
    assert cross_doc["content"]["cursor_error"]["code"] == "cross_tenant_cursor"
    assert cross_doc["content"]["cursor_error"]["recoverable"] is False


def test_cross_tenant_navigation_purges_cache_cursor_and_selection():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    tenant_c = fixture["tenants"]["tenant_c"]
    payload_a = fixture["payloads"]["tenant_a"]
    payload_b = fixture["payloads"]["tenant_b"]

    session = model.InventorySession(
        tenant_id=tenant_a,
        authorized_tenants={tenant_a, tenant_b},
        scopes=ALL_SCOPES,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
    )
    page1_a = session.update_query(payload_a, now=fixture["now"], page_size=2)
    alpha_key = page1_a["content"]["items"][0]["selection_key"]
    session.select_device(alpha_key, payload_a, now=fixture["now"])
    session.next_page(payload_a, now=fixture["now"])
    assert session.private_cache_tenants == (tenant_a,)
    assert session.query_state.cursor is not None
    assert session.query_state.selected_key == alpha_key

    # Switch to Tenant B: cache, cursor and selection from Tenant A are purged
    doc_b = session.switch_tenant(tenant_b, payload_b, now=fixture["now"])
    assert doc_b["access"]["status"] == "authorized"
    assert session.private_cache_tenants == (tenant_b,)
    assert session.query_state.cursor is None
    assert session.query_state.selected_key is None
    assert doc_b["content"]["selection"]["status"] == "cleared_tenant_switch"
    assert doc_b["content"]["selection"]["selection_key"] is None

    # Tenant B's "Example Beta Workstation" has Tenant B's selection_key, never Tenant A's
    beta_b = _row_by_name(doc_b, "Example Beta Workstation")
    assert beta_b["selection_key"] == "dev_fedcba9876543210fedcba9876543201"
    serialized_b = json.dumps(doc_b)
    assert alpha_key not in serialized_b
    assert "Example Alpha Laptop" not in serialized_b
    assert tenant_a not in serialized_b
    assert tenant_b not in serialized_b

    # Switching to unauthorized Tenant C fails closed with zero items and empty cache
    payload_c = copy.deepcopy(payload_b)
    payload_c["tenant_id"] = tenant_c
    payload_c["membership"] = {"status": "active", "tenant_id": tenant_c}
    doc_c = session.switch_tenant(tenant_c, payload_c, now=fixture["now"])
    assert doc_c["access"]["status"] == "denied"
    assert doc_c["content"]["state"] == "denied"
    assert doc_c["content"]["items"] == []
    assert session.private_cache_tenants == ()
    assert tenant_b not in json.dumps(doc_c)
    assert tenant_c not in json.dumps(doc_c)


def test_url_safety_and_no_private_identifiers_in_output():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]

    unsafe_urls = (
        "/inventory/devices?device_id=11111111-1111-4111-8111-111111111101",
        "/inventory/devices?q=02:00:00:00:00:01",
        "/inventory/devices?q=user@example.com",
        "/inventory/devices?q=11111111-1111-4111-8111-111111111101",
        "/inventory/devices?filter=platform:macos&filter=status:online",
        "/inventory/devices?q=",
        "/inventory/devices?page_size=201",
        "/inventory/devices?page_size=0",
        "/inventory/devices/../secrets",
        "https://example.com/inventory/devices",
    )
    for url in unsafe_urls:
        try:
            routes.parse_inventory_url(url)
        except routes.DeviceInventoryContractError:
            pass
        else:
            raise AssertionError(f"expected error for URL {url!r}")

    doc = model.render_device_inventory(
        fixture["payloads"]["tenant_a"],
        current_tenant_id=tenant_a,
        scopes=ALL_SCOPES,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )
    serialized = json.dumps(doc)
    assert tenant_a not in serialized
    assert tenant_b not in serialized
    for device in fixture["payloads"]["tenant_a"]["devices"]:
        assert device["device_id"] not in serialized
    assert shell_security.find_private_keys(doc) == []


def test_passive_only_and_wcag_semantics():
    fixture = _fixture()
    doc = model.render_device_inventory(
        fixture["payloads"]["tenant_a"],
        current_tenant_id=fixture["tenants"]["tenant_a"],
        scopes=ALL_SCOPES,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=fixture["now"],
    )
    assert doc["capabilities"] == {
        "read_only": True,
        "passive_discovery": True,
        "compute_opt_in_required": True,
        "actions": [],
    }
    assert doc["headings"][0] == {
        "level": 1,
        "id": "device-inventory-heading",
        "text": "Device inventory",
    }
    assert doc["wcag"]["table_semantics"] == {
        "role": "table",
        "sortable_aria_sort": True,
    }
    assert doc["wcag"]["status_text_not_color_only"] is True
    assert {r["aria_live"] for r in doc["live_regions"]} == {"polite", "assertive"}


def test_malformed_payloads_and_fixture_validation():
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]

    mutations = (
        lambda p: p["membership"].__setitem__("status", "pending"),
        lambda p: p.__setitem__("sources", {}),
        lambda p: p["devices"][0].__setitem__("management_status", "admin"),
        lambda p: p["devices"][0].__setitem__("observation_status", "sleeping"),
        lambda p: p["devices"][0].__setitem__("compute_opt_in", "forced"),
        lambda p: p["devices"][0]["facts"].__setitem__("raw_serial", []),
        lambda p: p["devices"][0]["facts"]["os_version"][0].__setitem__(
            "source", "undeclared"
        ),
        lambda p: p["devices"][0]["facts"]["os_version"][0].__setitem__(
            "status", "unsupported"
        ),
        lambda p: p["devices"][0]["revision"].__setitem__("label", None),
    )
    for mutate in mutations:
        payload = copy.deepcopy(fixture["payloads"]["tenant_a"])
        mutate(payload)
        try:
            model.render_device_inventory(
                payload,
                current_tenant_id=tenant_a,
                scopes=ALL_SCOPES,
                cursor_secret=SYNTHETIC_CURSOR_SECRET,
                now=fixture["now"],
            )
        except routes.DeviceInventoryContractError:
            pass
        else:
            raise AssertionError("expected DeviceInventoryContractError for malformed payload")

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            model.load_fixture(path)
        except model.DeviceInventoryModelError:
            pass
        else:
            raise AssertionError("expected error for non-synthetic fixture")


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "ROUTE TABLE") == routes.render_route_table()
    assert _block(text, "SORT FILTER TABLE") == routes.render_sort_filter_table()
    assert _block(text, "CASE TABLE") == model.render_case_table(fixture)
