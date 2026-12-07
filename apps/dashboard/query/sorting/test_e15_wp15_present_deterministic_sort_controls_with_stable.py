"""Offline tests for deterministic sort controls with stable cursor resets (E15-15, #1148).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- API-aligned tie order (equal keys broken deterministically on id ascending)
  and missing/null values sorted last in both asc and desc;
- multi-page keyset pagination across equal keys and nulls with zero skips
  or duplicates, plus fail-closed rejection of stale/tampered/mismatched/
  cross-tenant cursors with zero leaked rows;
- stable cursor resets on sort column or direction changes, idempotent
  preservation on no-op sort application, and URL-safe non-private state
  (cursor and tenant identifiers never enter URLs);
- slow consecutive sort requests with monotonic request_seq and tenant_epoch
  fences, SLOW_THRESHOLD_MS=1500 transition, and out-of-order stale response
  discard;
- accessible column headers (aria_sort, non-color-only direction cues,
  button_aria_label, 44 px targets) and polite/assertive live-region
  announcements naming the sorted column and direction;
- three-collections plane isolation, unverified field & opt-in preservation,
  passive-only capabilities, boundary states, and contract doc table sync.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MODULE_NAME = "e15_wp15_present_deterministic_sort_controls_with_stable"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


sorting_mod = _load_module(MODULE_NAME, MODULE_PATH)
api_query_pagination = _load_module(
    "e13_14_api_query_pagination_ref",
    ROOT / "services/api/query/pagination/query_pagination.py",
)

from services.api.architecture.contracts import pagination  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-15-query-sorting.md"
NOW = 1741510000


def _fixture() -> dict:
    return sorting_mod.load_fixture(FIXTURE_PATH)


def _secret(fixture: dict) -> bytes:
    return fixture["cursor_secret_example"].encode("utf-8")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_equal_keys_nulls_last_and_accessible_header_announcements() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    secret = _secret(fixture)

    for case in fixture["sort_order_cases"]:
        resource = case["resource"]
        spec = sorting_mod.get_resource_spec(resource)
        is_private = spec.plane.value == "private_user_device"
        view = sorting_mod.build_sort_grid_view(
            resource=resource,
            query_or_params=case["input_query"],
            records=fixture["datasets"][resource],
            current_tenant_id=tenant_a if is_private else None,
            membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
            scopes={spec.required_scope},
            cursor_secret=secret,
            now=NOW,
        )
        assert view["state"] == "ready", case["id"]
        assert [row["id"] for row in view["items"]] == case["expected_ids"], case["id"]

        # Verify accessible header aria_sort and non-color-only cues.
        expected_hdr = case["expected_active_header"]
        active_headers = [h for h in view["headers"] if h["active"]]
        assert len(active_headers) == 1, case["id"]
        hdr = active_headers[0]
        assert hdr["field"] == expected_hdr["field"], case["id"]
        assert hdr["role"] == "columnheader"
        assert hdr["aria_sort"] == expected_hdr["aria_sort"], case["id"]
        assert hdr["direction_label"] == expected_hdr["direction_label"], case["id"]
        assert hdr["non_color_only"] is True
        assert hdr["indicator"] in {"asc_arrow", "desc_arrow"}
        assert hdr["target_size_px"] >= shell_a11y.TARGET_SIZE_PX
        assert expected_hdr["direction_label"] in hdr["button_aria_label"]
        assert hdr["label"] in hdr["button_aria_label"]

        # Inactive sortable headers must expose aria_sort="none".
        for other in view["headers"]:
            if not other["active"]:
                assert other["aria_sort"] == "none", (case["id"], other["field"])
                assert other["indicator"] == "neutral"

        # Live-region polite announcement names the column label and direction.
        ann = view["announcement"]
        assert ann["role"] == "status"
        assert ann["aria_live"] == "polite"
        assert ann["aria_atomic"] is True
        assert hdr["label"] in ann["message"]
        assert expected_hdr["direction_label"] in ann["message"]


def test_tie_order_matches_api_query_pagination() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    secret = _secret(fixture)
    # Use non-null records with equal display_name and equal vendor to verify exact API parity.
    non_null_devices = [
        r for r in fixture["datasets"]["inventory_devices"] if r["observed_at"] is not None
    ]

    for sort_field in ("display_name", "vendor", "observed_at"):
        api_result = api_query_pagination.paginate(
            [
                {
                    "id": r["id"],
                    sort_field: (
                        sorting_mod.normalize_utc_timestamp(r[sort_field])
                        if sort_field == "observed_at"
                        else r[sort_field]
                    ),
                }
                for r in non_null_devices
            ],
            tenant_id=tenant_a,
            sort_field=sort_field,
            filters={},
            limit=50,
            now=NOW,
            secret=secret,
        )
        api_ids = [r["id"] for r in api_result["items"]]

        sort_state = sorting_mod.parse_sort_state(
            "inventory_devices", f"sort={sort_field}&order=asc"
        )
        ui_rows = sorting_mod.sort_records(
            "inventory_devices",
            non_null_devices,
            sort_state,
            active_tenant_id=tenant_a,
        )
        ui_ids = [r["id"] for r in ui_rows]
        assert ui_ids == api_ids, f"API tie-order mismatch on {sort_field}"


def test_keyset_pagination_with_equal_keys_and_nulls_has_no_skips_or_dups() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    secret = _secret(fixture)
    devices = fixture["datasets"]["inventory_devices"]

    for query in (
        "sort=display_name&order=asc&page_size=2",
        "sort=observed_at&order=asc&page_size=2",
        "sort=observed_at&order=desc&page_size=2",
    ):
        full_state = sorting_mod.parse_sort_state("inventory_devices", query.replace("&page_size=2", ""))
        expected_all = [
            r["id"]
            for r in sorting_mod.sort_records(
                "inventory_devices", devices, full_state, active_tenant_id=tenant_a
            )
        ]

        collected: list[str] = []
        cursor: str | None = None
        for _ in range(10):
            view = sorting_mod.build_sort_grid_view(
                resource="inventory_devices",
                query_or_params=query,
                records=devices,
                current_tenant_id=tenant_a,
                membership={"status": "active", "tenant_id": tenant_a},
                scopes={"tenant:read"},
                cursor=cursor,
                cursor_secret=secret,
                now=NOW,
            )
            assert view["state"] == "ready"
            assert view["pagination"]["cursor_in_url"] is False
            assert "cursor" not in view["route"]["query"]
            assert "cursor" not in view["route"]["url"]
            collected.extend(row["id"] for row in view["items"])
            cursor = view["pagination"]["next_cursor"]
            if cursor is None:
                break

        assert collected == expected_all, query
        assert len(collected) == len(set(collected)) == len(devices)


def test_stable_cursor_resets_and_idempotent_preservation() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    ctrl = sorting_mod.SortGridController(
        resource="inventory_devices",
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
    )

    # Set an active in-memory page-2 cursor.
    ctrl.set_cursor("opaque-synthetic-cursor-page-2")
    assert ctrl.cursor == "opaque-synthetic-cursor-page-2"

    # 1. Idempotent re-application of the same (sort, order) preserves the cursor.
    same_doc = ctrl.apply_sort("display_name", "asc", now_ms=10, preserve_on_noop=True)
    assert ctrl.cursor == "opaque-synthetic-cursor-page-2"
    assert same_doc["pagination"]["cursor_reset"] is False
    assert same_doc["pagination"]["cursor_in_url"] is False

    # 2. Toggling active column direction resets cursor to None.
    toggled = ctrl.toggle_column("display_name", now_ms=20)
    assert ctrl.cursor is None
    assert toggled["pagination"]["cursor_reset"] is True
    assert toggled["pagination"]["cursor_present"] is False
    assert toggled["route"]["query"] == "sort=display_name&order=desc"
    assert toggled["headers"][0]["aria_sort"] == "descending"

    # 3. Switching to another column resets cursor to None.
    ctrl.set_cursor("opaque-synthetic-cursor-page-3")
    switched = ctrl.toggle_column("observed_at", now_ms=30)
    assert ctrl.cursor is None
    assert switched["pagination"]["cursor_reset"] is True
    assert switched["route"]["query"] == "sort=observed_at&order=desc"

    # 4. Resetting sort restores default sort and clears cursor.
    ctrl.set_cursor("opaque-synthetic-cursor-page-4")
    reset_doc = ctrl.reset_sort(now_ms=40)
    assert ctrl.cursor is None
    assert reset_doc["pagination"]["cursor_reset"] is True
    assert reset_doc["route"]["query"] == "sort=display_name&order=asc"

    # 5. Browser Back restores prior sort state and resets cursor.
    ctrl.set_cursor("opaque-synthetic-cursor-page-5")
    back_doc = ctrl.navigate_back()
    assert ctrl.cursor is None
    assert back_doc["route"]["query"] == "sort=observed_at&order=desc"
    assert back_doc["pagination"]["cursor_reset"] is True


def test_stale_tampered_mismatched_and_cross_tenant_cursors_fail_closed() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    secret = _secret(fixture)
    devices = fixture["datasets"]["inventory_devices"]

    page1 = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=asc&page_size=2",
        records=devices,
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor_secret=secret,
        now=NOW,
    )
    cursor_p1 = page1["pagination"]["next_cursor"]
    assert isinstance(cursor_p1, str) and cursor_p1

    # 1. Expired (stale) cursor fails closed with zero rows and recoverable=True.
    stale = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=asc&page_size=2",
        records=devices,
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor=cursor_p1,
        cursor_secret=secret,
        now=NOW + 3600,
    )
    assert stale["state"] == "error"
    assert stale["items"] == []
    assert stale["error"]["reason"] == "stale_cursor"
    assert stale["error"]["recoverable"] is True
    assert stale["announcement"]["aria_live"] == "assertive"

    # 2. Sort-mismatched cursor (replayed after changing sort direction) fails closed.
    mismatched = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=desc&page_size=2",
        records=devices,
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor=cursor_p1,
        cursor_secret=secret,
        now=NOW,
    )
    assert mismatched["state"] == "error"
    assert mismatched["items"] == []
    assert mismatched["error"]["reason"] == "sort_mismatch_cursor"
    assert mismatched["error"]["recoverable"] is True

    # 3. Tampered cursor fails closed with zero rows.
    tampered = cursor_p1[:-1] + ("A" if cursor_p1[-1] != "A" else "B")
    bad = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=asc&page_size=2",
        records=devices,
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor=tampered,
        cursor_secret=secret,
        now=NOW,
    )
    assert bad["state"] == "error"
    assert bad["items"] == []
    assert bad["error"]["reason"] == "invalid_cursor"

    # 4. Cross-tenant cursor fails closed with recoverable=False and zero rows.
    cross = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=asc&page_size=2",
        records=[fixture["datasets"]["cross_tenant_device"]],
        current_tenant_id=tenant_b,
        membership={"status": "active", "tenant_id": tenant_b},
        scopes={"tenant:read"},
        cursor=cursor_p1,
        cursor_secret=secret,
        now=NOW,
    )
    assert cross["state"] == "error"
    assert cross["items"] == []
    assert cross["error"]["reason"] == "cross_tenant_cursor"
    assert cross["error"]["recoverable"] is False


def test_slow_consecutive_sort_requests_and_out_of_order_fencing() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    devices = fixture["datasets"]["inventory_devices"]
    hw = fixture["datasets"]["catalog_hardware"]

    # Case 1: Slow consecutive sort request superseded by newer sort.
    case1 = fixture["slow_consecutive_sort_cases"][0]
    ctrl = sorting_mod.SortGridController(
        resource=case1["resource"],
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        initial_query="sort=vendor&order=asc",
    )
    ctrl.set_cursor("opaque-page-cursor-before-sort")

    doc1 = ctrl.apply_sort(
        case1["first_sort"]["field"],
        case1["first_sort"]["order"],
        now_ms=case1["first_sort"]["at_ms"],
    )
    seq1 = doc1["request_seq"]
    assert doc1["state"] == "loading"
    assert doc1["aria_busy"] is True
    assert ctrl.cursor is None

    # Advance to SLOW_THRESHOLD_MS (1500 ms) -> transitions to slow.
    slow_doc = ctrl.tick(case1["slow_tick_ms"])
    assert slow_doc["state"] == "slow"
    assert slow_doc["aria_busy"] is True
    assert slow_doc["announcement"]["aria_live"] == "polite"

    # User triggers consecutive second sort while first is still slow in-flight.
    doc2 = ctrl.apply_sort(
        case1["second_sort"]["field"],
        case1["second_sort"]["order"],
        now_ms=case1["second_sort"]["at_ms"],
    )
    seq2 = doc2["request_seq"]
    assert seq2 > seq1
    assert ctrl.in_flight[seq1].cancelled is True
    assert doc2["state"] == "loading"
    assert doc2["aria_busy"] is True

    # Delayed response from seq 1 arrives -> must be discarded!
    after_stale = ctrl.receive_response(
        {
            "request_seq": seq1,
            "tenant_epoch": ctrl.tenant_epoch,
            "tenant_id": tenant_a,
            "resource": case1["resource"],
            "sort": case1["first_sort"]["field"],
            "order": case1["first_sort"]["order"],
            "http_status": 200,
            "items": devices,
        },
        now_ms=case1["stale_response_at_ms"],
    )
    assert after_stale["state"] == "loading"
    assert after_stale["items"] == []
    assert after_stale["discarded_count"] == case1["expected_discarded_count"]

    # Final response for seq 2 arrives -> settles cleanly with sorted items & announcement.
    settled = ctrl.receive_response(
        {
            "request_seq": seq2,
            "tenant_epoch": ctrl.tenant_epoch,
            "tenant_id": tenant_a,
            "resource": case1["resource"],
            "sort": case1["second_sort"]["field"],
            "order": case1["second_sort"]["order"],
            "http_status": 200,
            "items": devices,
        },
        now_ms=case1["final_response_at_ms"],
    )
    assert settled["state"] == "ready"
    assert settled["aria_busy"] is False
    assert settled["route"]["query"].startswith(
        f"sort={case1['expected_final_sort']}&order={case1['expected_final_order']}"
    )
    active_hdr = [h for h in settled["headers"] if h["active"]][0]
    assert active_hdr["aria_sort"] == case1["expected_aria_sort"]
    assert case1["expected_announcement_contains"] in settled["announcement"]["message"]

    # Case 2: Rapid triple sort with completely out-of-order responses [2, 1, 3].
    case2 = fixture["slow_consecutive_sort_cases"][1]
    cat_ctrl = sorting_mod.SortGridController(
        resource=case2["resource"],
        scopes={"catalog:read"},
        initial_query="sort=category&order=asc",
    )
    dispatched = []
    for step in case2["steps"]:
        d = cat_ctrl.apply_sort(step["field"], step["order"], now_ms=step["at_ms"])
        dispatched.append((d["request_seq"], step["field"], step["order"]))

    for idx in case2["response_arrival_order"]:
        seq, fld, ord_dir = dispatched[idx - 1]
        res_doc = cat_ctrl.receive_response(
            {
                "request_seq": seq,
                "tenant_epoch": cat_ctrl.tenant_epoch,
                "tenant_id": None,
                "resource": case2["resource"],
                "sort": fld,
                "order": ord_dir,
                "http_status": 200,
                "items": hw,
            },
            now_ms=500 + idx * 10,
        )
    assert res_doc["state"] == "ready"
    assert res_doc["discarded_count"] == case2["expected_discarded_count"]
    assert res_doc["route"]["query"].startswith(
        f"sort={case2['expected_final_sort']}&order={case2['expected_final_order']}"
    )

    # Case 3: Tenant swap during in-flight sort discards delayed prior-tenant response.
    swap_ctrl = sorting_mod.SortGridController(
        resource="inventory_devices",
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
    )
    pending = swap_ctrl.apply_sort("observed_at", "desc", now_ms=0)
    old_seq = pending["request_seq"]
    old_epoch = pending["tenant_epoch"]

    swapped = swap_ctrl.swap_tenant(
        tenant_b,
        membership={"status": "active", "tenant_id": tenant_b},
        scopes={"tenant:read"},
        now_ms=100,
    )
    assert swapped["tenant_epoch"] == old_epoch + 1
    assert swapped["items"] == []

    late_prior = swap_ctrl.receive_response(
        {
            "request_seq": old_seq,
            "tenant_epoch": old_epoch,
            "tenant_id": tenant_a,
            "resource": "inventory_devices",
            "sort": "observed_at",
            "order": "desc",
            "http_status": 200,
            "items": devices,
        },
        now_ms=200,
    )
    assert late_prior["items"] == []
    assert swap_ctrl.discarded_responses[-1]["disposition"] == "discarded_prior_tenant"


def test_url_roundtrip_and_rejection_cases() -> None:
    fixture = _fixture()
    for resource, spec in sorting_mod.RESOURCE_SORT_SPECS.items():
        for empty_input in (None, "", "?", {}):
            state = sorting_mod.parse_sort_state(resource, empty_input)
            assert state.is_default is True
            assert state.sort == spec.default_sort
            assert state.order == spec.default_order
            assert sorting_mod.parse_sort_url(state.to_url()) == state

    for case in fixture["rejection_cases"]:
        with pytest.raises(sorting_mod.QuerySortingContractError) as exc_info:
            sorting_mod.parse_sort_state(case["resource"], case["input_query"])
        assert exc_info.value.code == case["expected_error"], case["id"]
        assert fixture["tenants"]["tenant_a"] not in exc_info.value.message

    for bad_url in (
        "/inventory/../etc/passwd",
        "https://example.invalid/inventory/devices?sort=display_name",
        "/inventory/devices#sort=display_name",
        "/inventory/devices/dev_0123456789abcdef0123456789abcdef",
        "/unknown/route?sort=display_name",
    ):
        with pytest.raises(sorting_mod.QuerySortingContractError):
            sorting_mod.parse_sort_url(bad_url)


def test_three_collections_isolation_provenance_and_boundaries() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    secret = _secret(fixture)

    # Cross-tenant record in private plane fails closed.
    with pytest.raises(sorting_mod.QuerySortingSecurityError) as exc_info:
        sorting_mod.sort_records(
            "inventory_devices",
            [fixture["datasets"]["cross_tenant_device"]],
            sorting_mod.parse_sort_state("inventory_devices", "sort=display_name"),
            active_tenant_id=tenant_a,
        )
    assert exc_info.value.code == "cross_tenant_record"

    # Shared catalog rejects tenant context & unit-specific fields.
    with pytest.raises(sorting_mod.QuerySortingSecurityError) as exc_cat:
        sorting_mod.evaluate_resource_access(
            "catalog_hardware",
            current_tenant_id=tenant_a,
            scopes={"catalog:read"},
        )
    assert exc_cat.value.code == "tenant_context_on_shared_catalog"

    bad_hw = dict(fixture["datasets"]["catalog_hardware"][0], tenant_id=tenant_a)
    with pytest.raises(sorting_mod.QuerySortingSecurityError) as exc_unit:
        sorting_mod.sort_records(
            "catalog_hardware",
            [bad_hw],
            sorting_mod.parse_sort_state("catalog_hardware", "sort=display_name"),
        )
    assert exc_unit.value.code == "unit_record_in_shared_catalog"

    # Unverified fields, provenance, and compute_opt_in remain explicit; passive-only.
    dev_view = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=asc",
        records=fixture["datasets"]["inventory_devices"],
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor_secret=secret,
        now=NOW,
    )
    assert dev_view["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }
    by_id = {row["id"]: row for row in dev_view["items"]}
    assert by_id["example-dev-03"]["unverified_fields"] == ["model", "observed_at"]
    assert by_id["example-dev-03"]["compute_opt_in"] == "not_opted_in"
    assert by_id["example-dev-05"]["provenance_status"] == "conflicting"

    # Replay all boundary cases and verify WCAG 2.2 AA metadata.
    for bcase in fixture["boundary_cases"]:
        resource = bcase["resource"]
        records = [] if bcase.get("empty_records") else fixture["datasets"][resource]
        tenant_id = fixture["tenants"][bcase["tenant"]] if bcase["tenant"] else None
        view = sorting_mod.build_sort_grid_view(
            resource=resource,
            query_or_params=bcase["query"],
            records=records,
            current_tenant_id=tenant_id,
            membership=bcase["membership"],
            scopes=set(bcase["scopes"]),
            cursor_secret=secret,
            now=NOW,
            loading=bcase["loading"],
            elapsed_ms=bcase["elapsed_ms"],
            http_status=bcase["http_status"],
            error_code=bcase.get("error_code"),
        )
        assert view["state"] == bcase["expected_state"], bcase["id"]
        assert view["access"]["status"] == bcase["expected_access"], bcase["id"]
        assert view["announcement"]["aria_live"] == bcase["expected_politeness"], bcase["id"]
        assert view["aria_busy"] is bcase["expected_aria_busy"], bcase["id"]
        if "expected_code" in bcase:
            assert view["access"]["code"] == bcase["expected_code"], bcase["id"]
        if bcase["expected_access"] == "denied":
            assert view["items"] == []
            assert view["headers"] == []
        assert view["wcag"]["target_size_px"] >= 44
        assert view["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
        assert view["wcag"]["table_semantics"]["sortable_aria_sort"] is True
        assert view["wcag"]["table_semantics"]["non_color_only"] is True
        if tenant_a:
            assert tenant_a not in json.dumps(view)


def test_contract_doc_tables_stay_in_sync() -> None:
    doc = DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc, "RESOURCE TABLE") == sorting_mod.render_resource_table()
    assert _block(doc, "SORT TABLE") == sorting_mod.render_sort_table()
    assert _block(doc, "BOUNDARY TABLE") == sorting_mod.render_boundary_table()
