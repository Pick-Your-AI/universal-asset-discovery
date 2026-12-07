"""Offline contract tests for UAD-E15-WP15-T01-ST01 (#1169).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e15/query/sorting/`` against the parent T01 module
(``apps/dashboard/query/sorting/e15_wp15_present_deterministic_sort_controls_with_stable.py``)
and the E13-14 API query pagination reference
(``services/api/query/pagination/query_pagination.py``), covering:
  - Equal sort keys broken deterministically on ``id`` ascending (API parity)
  - Missing/null and blank values sorted last (``NULLS LAST``) in both ``asc``
    and ``desc``, with multi-null ties broken by ``id`` ascending
  - Explicit-offset UTC timestamp normalization and comparison
  - Multi-page keyset pagination across equal keys and nulls with zero skips
    or duplicates and ``cursor_in_url: false``
  - Stable cursor resets on column/direction/reset/back changes and cursor
    preservation on idempotent no-op sort re-applications
  - Slow consecutive sort requests (``SLOW_THRESHOLD_MS = 1500``), monotonic
    ``request_seq`` / ``tenant_epoch`` fences, and out-of-order response discard
  - WCAG 2.2 AA accessible column headers (``aria_sort``, non-color-only
    cues, 44 px targets), polite/assertive live-region announcements, and
    passive-only capabilities
  - Fail-closed negative controls for URLs/queries, cursors, three-collections
    isolation, stale/malformed responses, and record/fixture validation

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


sorting_mod = _load_module(
    "e15_wp15_st01_sorting_parent_ref",
    ROOT
    / "apps"
    / "dashboard"
    / "query"
    / "sorting"
    / "e15_wp15_present_deterministic_sort_controls_with_stable.py",
)
api_query_pagination = _load_module(
    "e15_wp15_st01_api_query_pagination_ref",
    ROOT / "services" / "api" / "query" / "pagination" / "query_pagination.py",
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "query" / "sorting"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "query" / "sorting" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-15-query-sorting.md"

CASES_DATA = sorting_mod.load_fixture(CASES_PATH)
CONTROLS_DATA = sorting_mod.load_fixture(CONTROLS_PATH)
DATASETS = CASES_DATA["datasets"]
TENANTS = CASES_DATA["tenants"]
NOW = CASES_DATA["now"]
SECRET = CASES_DATA["cursor_secret_example"].encode("utf-8")

SORT_ORDER_CASES = CASES_DATA["sort_order_cases"]
PAGINATION_CASES = CASES_DATA["pagination_cases"]
CURSOR_RESET_CASES = CASES_DATA["cursor_reset_cases"]
SLOW_CONSECUTIVE_CASES = CASES_DATA["slow_consecutive_sort_cases"]
ROUTE_URL_CASES = CASES_DATA["route_and_url_cases"]
BOUNDARY_CASES = CASES_DATA["boundary_cases"]
CONTROLS = CONTROLS_DATA["controls"]

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "QuerySortingContractError": sorting_mod.QuerySortingContractError,
    "QuerySortingValidationError": sorting_mod.QuerySortingValidationError,
    "QuerySortingSecurityError": sorting_mod.QuerySortingSecurityError,
}


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _control(control_id: str) -> dict[str, Any]:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def _assert_safe_view(view: dict[str, Any], label: str) -> None:
    assert view["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }, label
    assert view["pagination"]["cursor_in_url"] is False, label
    assert "cursor" not in view["route"]["query"], label
    assert "cursor" not in view["route"]["url"], label
    for tenant_id in TENANTS.values():
        assert tenant_id not in view["route"]["url"], label
        assert tenant_id not in json.dumps(view["announcement"]), label


def test_fixture_layout_synthetic_labeling_and_contract_sync() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 1169
        assert data["work_item"] == "UAD-E15-WP15-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP15-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    for group in (
        SORT_ORDER_CASES,
        PAGINATION_CASES,
        CURSOR_RESET_CASES,
        SLOW_CONSECUTIVE_CASES,
        ROUTE_URL_CASES,
        BOUNDARY_CASES,
    ):
        assert group and all(item.get("synthetic") is True and item["id"] for item in group)
        assert len({item["id"] for item in group}) == len(group)

    assert {"equal_keys", "nulls_last"} <= {c["category"] for c in SORT_ORDER_CASES}
    assert {"slow_superseded", "out_of_order_triple", "tenant_swap_fencing"} <= {
        c["kind"] for c in SLOW_CONSECUTIVE_CASES
    }
    assert {
        "url_and_query_validation",
        "cursor_validation",
        "plane_isolation",
        "concurrency_fencing",
        "record_and_fixture_validation",
    } <= {ctrl["category"] for ctrl in CONTROLS}
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)

    parent_fixture = sorting_mod.load_fixture(PARENT_FIXTURE_PATH)
    assert parent_fixture["synthetic"] is True

    doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc, "RESOURCE TABLE") == sorting_mod.render_resource_table()
    assert _block(doc, "SORT TABLE") == sorting_mod.render_sort_table()
    assert _block(doc, "BOUNDARY TABLE") == sorting_mod.render_boundary_table()


@pytest.mark.parametrize(
    "case", SORT_ORDER_CASES, ids=[c["id"] for c in SORT_ORDER_CASES]
)
def test_sort_order_equal_keys_nulls_and_accessible_headers(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = sorting_mod.get_resource_spec(resource)
    is_private = spec.plane.value == "private_user_device"
    tenant_a = TENANTS["tenant_a"]

    view = sorting_mod.build_sort_grid_view(
        resource=resource,
        query_or_params=case["input_query"],
        records=DATASETS[resource],
        current_tenant_id=tenant_a if is_private else None,
        membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
        scopes={spec.required_scope},
        cursor_secret=SECRET,
        now=NOW,
    )
    _assert_safe_view(view, case["id"])
    assert view["state"] == "ready", case["id"]
    assert view["route"]["collection"] == spec.collection, case["id"]
    assert [row["id"] for row in view["items"]] == case["expected_ids"], case["id"]

    # Accessible active & inactive column headers
    expected_hdr = case["expected_active_header"]
    active_headers = [h for h in view["headers"] if h["active"]]
    assert len(active_headers) == 1, case["id"]
    hdr = active_headers[0]
    assert hdr["field"] == expected_hdr["field"], case["id"]
    assert hdr["label"] == expected_hdr["label"], case["id"]
    assert hdr["role"] == "columnheader", case["id"]
    assert hdr["aria_sort"] == expected_hdr["aria_sort"], case["id"]
    assert hdr["direction_label"] == expected_hdr["direction_label"], case["id"]
    assert hdr["indicator"] == expected_hdr["indicator"], case["id"]
    assert hdr["non_color_only"] is True, case["id"]
    assert hdr["target_size_px"] >= shell_a11y.TARGET_SIZE_PX, case["id"]
    assert expected_hdr["direction_label"] in hdr["button_aria_label"], case["id"]
    assert hdr["label"] in hdr["button_aria_label"], case["id"]

    for other in view["headers"]:
        if not other["active"]:
            assert other["aria_sort"] == "none", (case["id"], other["field"])
            assert other["direction_label"] == "unsorted", (case["id"], other["field"])
            assert other["indicator"] == "neutral", (case["id"], other["field"])

    ann = view["announcement"]
    assert ann["role"] == "status", case["id"]
    assert ann["aria_live"] == "polite", case["id"]
    assert ann["aria_atomic"] is True, case["id"]
    assert case["expected_announcement_contains"] in ann["message"], case["id"]


def test_api_tie_break_parity_and_unverified_preservation() -> None:
    tenant_a = TENANTS["tenant_a"]
    non_null_devices = [
        r for r in DATASETS["inventory_devices"] if r["observed_at"] is not None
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
            secret=SECRET,
        )
        sort_state = sorting_mod.parse_sort_state(
            "inventory_devices", f"sort={sort_field}&order=asc"
        )
        ui_rows = sorting_mod.sort_records(
            "inventory_devices",
            non_null_devices,
            sort_state,
            active_tenant_id=tenant_a,
        )
        assert [r["id"] for r in ui_rows] == [
            r["id"] for r in api_result["items"]
        ], sort_field

    # Explicit UTC projection and unverified/provenance/opt-in preservation
    dev_view = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=observed_at&order=asc",
        records=DATASETS["inventory_devices"],
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor_secret=SECRET,
        now=NOW,
    )
    by_id = {row["id"]: row for row in dev_view["items"]}
    assert by_id["example-dev-02"]["observed_at"] == "2026-03-09T10:00:00Z"
    assert by_id["example-dev-03"]["unverified_fields"] == ["model", "observed_at"]
    assert by_id["example-dev-03"]["compute_opt_in"] == "not_opted_in"
    assert by_id["example-dev-05"]["provenance_status"] == "conflicting"


@pytest.mark.parametrize(
    "case", PAGINATION_CASES, ids=[c["id"] for c in PAGINATION_CASES]
)
def test_keyset_pagination_cases(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = sorting_mod.get_resource_spec(resource)
    is_private = spec.plane.value == "private_user_device"
    tenant_a = TENANTS["tenant_a"]

    pages: list[list[str]] = []
    cursor: str | None = None
    for _ in range(len(case["expected_pages"]) + 2):
        view = sorting_mod.build_sort_grid_view(
            resource=resource,
            query_or_params=case["query"],
            records=DATASETS[resource],
            current_tenant_id=tenant_a if is_private else None,
            membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
            scopes={spec.required_scope},
            cursor=cursor,
            cursor_secret=SECRET,
            now=NOW,
        )
        _assert_safe_view(view, case["id"])
        assert view["state"] == "ready", case["id"]
        pages.append([row["id"] for row in view["items"]])
        cursor = view["pagination"]["next_cursor"]
        if cursor is None:
            break

    assert pages == case["expected_pages"], case["id"]
    flat = [item_id for page in pages for item_id in page]
    assert len(flat) == len(set(flat)) == len(DATASETS[resource]), case["id"]


@pytest.mark.parametrize(
    "case", CURSOR_RESET_CASES, ids=[c["id"] for c in CURSOR_RESET_CASES]
)
def test_stable_cursor_reset_journeys(case: dict[str, Any]) -> None:
    tenant_a = TENANTS["tenant_a"]
    ctrl = sorting_mod.SortGridController(
        resource=case["resource"],
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        initial_query=case["initial_query"],
    )
    ctrl.set_cursor(case["seed_cursor"])
    assert ctrl.cursor == case["seed_cursor"]

    for idx, step in enumerate(case["steps"]):
        action = step["action"]
        if action == "set_cursor":
            ctrl.set_cursor(step["cursor"])
            assert ctrl.cursor == step["cursor"]
            continue

        if action == "apply_sort":
            doc = ctrl.apply_sort(
                step["field"],
                step["order"],
                now_ms=step["now_ms"],
                preserve_on_noop=step.get("preserve_on_noop", True),
            )
        elif action == "toggle_column":
            doc = ctrl.toggle_column(step["field"], now_ms=step["now_ms"])
        elif action == "reset_sort":
            doc = ctrl.reset_sort(now_ms=step["now_ms"])
        elif action == "navigate_back":
            doc = ctrl.navigate_back()
        else:
            raise AssertionError(f"unsupported step action {action!r}")

        _assert_safe_view(doc, f"{case['id']}[{idx}]")
        assert doc["pagination"]["cursor_present"] is step["expected_cursor_present"], (
            case["id"],
            idx,
        )
        assert doc["pagination"]["cursor_reset"] is step["expected_cursor_reset"], (
            case["id"],
            idx,
        )
        assert doc["route"]["query"] == step["expected_query"], (case["id"], idx)


@pytest.mark.parametrize(
    "case", SLOW_CONSECUTIVE_CASES, ids=[c["id"] for c in SLOW_CONSECUTIVE_CASES]
)
def test_slow_consecutive_sort_request_fencing(case: dict[str, Any]) -> None:
    tenant_a = TENANTS["tenant_a"]
    tenant_b = TENANTS["tenant_b"]
    kind = case["kind"]

    if kind == "slow_superseded":
        ctrl = sorting_mod.SortGridController(
            resource=case["resource"],
            tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes={"tenant:read"},
            initial_query=case["initial_query"],
        )
        ctrl.set_cursor("opaque-synthetic-cursor-before-sort")
        doc1 = ctrl.apply_sort(
            case["first_sort"]["field"],
            case["first_sort"]["order"],
            now_ms=case["first_sort"]["at_ms"],
        )
        seq1 = doc1["request_seq"]
        assert doc1["state"] == "loading"
        assert doc1["aria_busy"] is True
        assert ctrl.cursor is None

        before_slow = ctrl.tick(case["before_slow_tick_ms"])
        assert before_slow["state"] == "loading"
        assert before_slow["aria_busy"] is True

        slow_doc = ctrl.tick(case["slow_tick_ms"])
        assert slow_doc["state"] == "slow"
        assert slow_doc["aria_busy"] is True
        assert slow_doc["announcement"]["aria_live"] == "polite"

        doc2 = ctrl.apply_sort(
            case["second_sort"]["field"],
            case["second_sort"]["order"],
            now_ms=case["second_sort"]["at_ms"],
        )
        seq2 = doc2["request_seq"]
        assert seq2 > seq1
        assert ctrl.in_flight[seq1].cancelled is True
        assert ctrl.in_flight[seq1].cancel_reason == "superseded_by_newer_sort"

        after_stale = ctrl.receive_response(
            {
                "request_seq": seq1,
                "tenant_epoch": ctrl.tenant_epoch,
                "tenant_id": tenant_a,
                "resource": case["resource"],
                "sort": case["first_sort"]["field"],
                "order": case["first_sort"]["order"],
                "http_status": 200,
                "items": DATASETS[case["resource"]],
            },
            now_ms=case["stale_response_at_ms"],
        )
        assert after_stale["state"] == "loading"
        assert after_stale["items"] == []
        assert after_stale["discarded_count"] == case["expected_discarded_count"]

        settled = ctrl.receive_response(
            {
                "request_seq": seq2,
                "tenant_epoch": ctrl.tenant_epoch,
                "tenant_id": tenant_a,
                "resource": case["resource"],
                "sort": case["second_sort"]["field"],
                "order": case["second_sort"]["order"],
                "http_status": 200,
                "items": DATASETS[case["resource"]],
            },
            now_ms=case["final_response_at_ms"],
        )
        _assert_safe_view(settled, case["id"])
        assert settled["state"] == "ready"
        assert settled["aria_busy"] is False
        assert [row["id"] for row in settled["items"]] == case["expected_final_ids"]
        assert settled["route"]["query"].startswith(
            f"sort={case['expected_final_sort']}&order={case['expected_final_order']}"
        )
        active_hdr = next(h for h in settled["headers"] if h["active"])
        assert active_hdr["aria_sort"] == case["expected_aria_sort"]
        assert case["expected_announcement_contains"] in settled["announcement"]["message"]

    elif kind == "out_of_order_triple":
        ctrl = sorting_mod.SortGridController(
            resource=case["resource"],
            scopes={"catalog:read"},
            initial_query=case["initial_query"],
        )
        dispatched: list[tuple[int, str, str]] = []
        for step in case["steps"]:
            doc = ctrl.apply_sort(step["field"], step["order"], now_ms=step["at_ms"])
            dispatched.append((doc["request_seq"], step["field"], step["order"]))

        res_doc: dict[str, Any] = {}
        for idx in case["response_arrival_order"]:
            seq, fld, ord_dir = dispatched[idx - 1]
            res_doc = ctrl.receive_response(
                {
                    "request_seq": seq,
                    "tenant_epoch": ctrl.tenant_epoch,
                    "tenant_id": None,
                    "resource": case["resource"],
                    "sort": fld,
                    "order": ord_dir,
                    "http_status": 200,
                    "items": DATASETS[case["resource"]],
                },
                now_ms=500 + idx * 10,
            )
        _assert_safe_view(res_doc, case["id"])
        assert res_doc["state"] == "ready"
        assert res_doc["discarded_count"] == case["expected_discarded_count"]
        assert [row["id"] for row in res_doc["items"]] == case["expected_final_ids"]
        assert res_doc["route"]["query"].startswith(
            f"sort={case['expected_final_sort']}&order={case['expected_final_order']}"
        )

    elif kind == "tenant_swap_fencing":
        ctrl = sorting_mod.SortGridController(
            resource=case["resource"],
            tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes={"tenant:read"},
        )
        pending = ctrl.apply_sort(
            case["sort"]["field"],
            case["sort"]["order"],
            now_ms=case["sort"]["at_ms"],
        )
        old_seq = pending["request_seq"]
        old_epoch = pending["tenant_epoch"]

        slow_doc = ctrl.tick(case["slow_tick_ms"])
        assert slow_doc["state"] == "slow"

        swapped = ctrl.swap_tenant(
            tenant_b,
            membership={"status": "active", "tenant_id": tenant_b},
            scopes={"tenant:read"},
            now_ms=case["swap_at_ms"],
        )
        assert swapped["tenant_epoch"] == old_epoch + 1
        assert swapped["items"] == []
        assert ctrl.in_flight[old_seq].cancelled is True
        assert ctrl.in_flight[old_seq].cancel_reason == "tenant_switched"

        late = ctrl.receive_response(
            {
                "request_seq": old_seq,
                "tenant_epoch": old_epoch,
                "tenant_id": tenant_a,
                "resource": case["resource"],
                "sort": case["sort"]["field"],
                "order": case["sort"]["order"],
                "http_status": 200,
                "items": DATASETS[case["resource"]],
            },
            now_ms=case["late_response_at_ms"],
        )
        assert late["items"] == []
        assert ctrl.discarded_responses[-1]["disposition"] == case["expected_disposition"]
        assert ctrl.discarded_responses[-1]["reason"] == case["expected_reason"]
    else:
        raise AssertionError(f"unsupported slow consecutive case kind {kind!r}")


@pytest.mark.parametrize(
    "case", ROUTE_URL_CASES, ids=[c["id"] for c in ROUTE_URL_CASES]
)
def test_route_and_url_roundtrip_cases(case: dict[str, Any]) -> None:
    parsed = sorting_mod.parse_sort_url(case["url"])
    assert parsed.resource == case["resource"], case["id"]
    assert parsed.sort == case["expected_sort"], case["id"]
    assert parsed.order == case["expected_order"], case["id"]
    assert parsed.to_url() == case["expected_canonical_url"], case["id"]
    assert sorting_mod.parse_sort_url(parsed.to_url()) == parsed, case["id"]
    assert parsed.to_public_dict()["cursor_in_url"] is False, case["id"]


@pytest.mark.parametrize(
    "case", BOUNDARY_CASES, ids=[c["id"] for c in BOUNDARY_CASES]
)
def test_boundary_state_and_wcag_cases(case: dict[str, Any]) -> None:
    resource = case["resource"]
    records = [] if case.get("empty_records") else DATASETS[resource]
    tenant_id = TENANTS[case["tenant"]] if case["tenant"] else None

    view = sorting_mod.build_sort_grid_view(
        resource=resource,
        query_or_params=case["query"],
        records=records,
        current_tenant_id=tenant_id,
        membership=case["membership"],
        scopes=set(case["scopes"]),
        cursor_secret=SECRET,
        now=NOW,
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    _assert_safe_view(view, case["id"])
    assert view["state"] == case["expected_state"], case["id"]
    assert view["access"]["status"] == case["expected_access"], case["id"]
    assert view["announcement"]["aria_live"] == case["expected_politeness"], case["id"]
    assert view["aria_busy"] is case["expected_aria_busy"], case["id"]
    if "expected_code" in case:
        assert view["access"]["code"] == case["expected_code"], case["id"]
    if case["expected_access"] == "denied":
        assert view["items"] == [], case["id"]
        assert view["headers"] == [], case["id"]
    assert view["wcag"]["target_size_px"] >= 44, case["id"]
    assert view["wcag"]["breakpoints_px"] == {"mobile": 640, "tablet": 1024}, case["id"]
    assert view["wcag"]["table_semantics"] == {
        "role": "grid",
        "columnheader_role": "columnheader",
        "sortable_aria_sort": True,
        "non_color_only": True,
    }, case["id"]
    assert set(sorting_mod.KEYBOARD) <= set(view["wcag"]["keyboard"]), case["id"]


def _nc_query_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-001-URL-AND-QUERY-REJECTIONS")["query_cases"]


def _nc_url_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-001-URL-AND-QUERY-REJECTIONS")["url_cases"]


@pytest.mark.parametrize(
    "case", _nc_query_cases(), ids=[c["case_id"] for c in _nc_query_cases()]
)
def test_negative_control_query_rejections(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        sorting_mod.parse_sort_state(case["resource"], case["input_query"])
    assert exc_info.value.code == case["expected_code"], case["case_id"]
    assert TENANTS["tenant_a"] not in exc_info.value.message


@pytest.mark.parametrize(
    "case", _nc_url_cases(), ids=[c["case_id"] for c in _nc_url_cases()]
)
def test_negative_control_url_rejections(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        sorting_mod.parse_sort_url(case["url"])
    assert exc_info.value.code == case["expected_code"], case["case_id"]


def _nc_cursor_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-002-CURSOR-FAIL-CLOSED")["cases"]


@pytest.mark.parametrize(
    "case", _nc_cursor_cases(), ids=[c["case_id"] for c in _nc_cursor_cases()]
)
def test_negative_control_cursor_fail_closed(case: dict[str, Any]) -> None:
    tenant_a = TENANTS["tenant_a"]
    tenant_b = TENANTS["tenant_b"]
    devices = DATASETS["inventory_devices"]

    page1 = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params="sort=display_name&order=asc&page_size=2",
        records=devices,
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
        cursor_secret=SECRET,
        now=NOW,
    )
    cursor_p1 = page1["pagination"]["next_cursor"]
    assert isinstance(cursor_p1, str) and cursor_p1

    kind = case["kind"]
    if kind == "tampered":
        used_cursor = cursor_p1[:-1] + ("A" if cursor_p1[-1] != "A" else "B")
    else:
        used_cursor = cursor_p1

    if kind == "cross_tenant":
        target_tenant = tenant_b
        target_records = [DATASETS["cross_tenant_device"]]
    else:
        target_tenant = tenant_a
        target_records = devices

    result = sorting_mod.build_sort_grid_view(
        resource="inventory_devices",
        query_or_params=case["query"],
        records=target_records,
        current_tenant_id=target_tenant,
        membership={"status": "active", "tenant_id": target_tenant},
        scopes={"tenant:read"},
        cursor=used_cursor,
        cursor_secret=SECRET,
        now=NOW + case["now_offset"],
    )
    _assert_safe_view(result, case["case_id"])
    assert result["state"] == case["expected_state"], case["case_id"]
    assert result["items"] == [], case["case_id"]
    assert result["error"]["code"] == case["expected_error_code"], case["case_id"]
    assert result["error"]["reason"] == case["expected_reason"], case["case_id"]
    assert result["error"]["recoverable"] is case["expected_recoverable"], case["case_id"]
    assert result["announcement"]["aria_live"] == case["expected_politeness"], case["case_id"]


def _nc_isolation_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-003-THREE-COLLECTIONS-ISOLATION")["cases"]


@pytest.mark.parametrize(
    "case", _nc_isolation_cases(), ids=[c["case_id"] for c in _nc_isolation_cases()]
)
def test_negative_control_three_collections_isolation(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    kind = case["kind"]
    resource = case["resource"]

    if kind == "cross_tenant_record":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.sort_records(
                resource,
                [DATASETS["cross_tenant_device"]],
                sorting_mod.parse_sort_state(resource, "sort=display_name"),
                active_tenant_id=TENANTS["tenant_a"],
            )
    elif kind == "invalid_tenant_context":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.evaluate_resource_access(
                resource,
                current_tenant_id=case["tenant_id"],
                membership={"status": "active", "tenant_id": case["tenant_id"]},
                scopes={"tenant:read"},
            )
    elif kind == "tenant_on_shared_catalog":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.evaluate_resource_access(
                resource,
                current_tenant_id=case["tenant_id"],
                scopes={"catalog:read"},
            )
    elif kind == "membership_on_shared_catalog":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.evaluate_resource_access(
                resource,
                membership=case["membership"],
                scopes={"catalog:read"},
            )
    elif kind == "unit_field_in_shared_catalog":
        bad_rec = copy.deepcopy(DATASETS[resource][0])
        bad_rec[case["injected_field"]] = case["injected_value"]
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.sort_records(
                resource,
                [bad_rec],
                sorting_mod.parse_sort_state(resource, "sort=display_name"),
            )
    else:
        raise AssertionError(f"unsupported isolation case kind {kind!r}")

    assert exc_info.value.code == case["expected_code"], case["case_id"]


def _nc_response_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-004-STALE-AND-MALFORMED-RESPONSES")["cases"]


@pytest.mark.parametrize(
    "case", _nc_response_cases(), ids=[c["case_id"] for c in _nc_response_cases()]
)
def test_negative_control_stale_and_malformed_responses(case: dict[str, Any]) -> None:
    tenant_a = TENANTS["tenant_a"]
    tenant_b = TENANTS["tenant_b"]
    ctrl = sorting_mod.SortGridController(
        resource="inventory_devices",
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
    )
    first = ctrl.apply_sort("display_name", "asc", now_ms=0, preserve_on_noop=False)
    seq1 = first["request_seq"]
    assert first["state"] == "loading"
    assert seq1 >= 1

    kind = case["kind"]
    if kind == "stale_seq":
        second = ctrl.apply_sort("observed_at", "desc", now_ms=50)
        assert second["request_seq"] > seq1
        doc = ctrl.receive_response(
            {
                "request_seq": seq1,
                "tenant_epoch": ctrl.tenant_epoch,
                "tenant_id": tenant_a,
                "resource": "inventory_devices",
                "sort": "display_name",
                "order": "asc",
                "http_status": 200,
                "items": DATASETS["inventory_devices"],
            },
            now_ms=100,
        )
        assert doc["state"] == case["expected_state"]
        assert doc["items"] == []
        assert ctrl.discarded_responses[-1]["disposition"] == case["expected_disposition"]
        assert ctrl.discarded_responses[-1]["reason"] == case["expected_reason"]
    elif kind == "wrong_order":
        doc = ctrl.receive_response(
            {
                "request_seq": seq1,
                "tenant_epoch": ctrl.tenant_epoch,
                "tenant_id": tenant_a,
                "resource": "inventory_devices",
                "sort": "display_name",
                "order": "desc",
                "http_status": 200,
                "items": DATASETS["inventory_devices"],
            },
            now_ms=100,
        )
        assert doc["state"] == case["expected_state"]
        assert doc["items"] == []
        assert ctrl.discarded_responses[-1]["disposition"] == case["expected_disposition"]
        assert ctrl.discarded_responses[-1]["reason"] == case["expected_reason"]
    elif kind == "wrong_tenant":
        doc = ctrl.receive_response(
            {
                "request_seq": seq1,
                "tenant_epoch": ctrl.tenant_epoch,
                "tenant_id": tenant_b,
                "resource": "inventory_devices",
                "sort": "display_name",
                "order": "asc",
                "http_status": 200,
                "items": [DATASETS["cross_tenant_device"]],
            },
            now_ms=100,
        )
        assert doc["state"] == case["expected_state"]
        assert doc["items"] == []
        assert ctrl.discarded_responses[-1]["disposition"] == case["expected_disposition"]
        assert ctrl.discarded_responses[-1]["reason"] == case["expected_reason"]
    elif kind == "malformed_items":
        doc = ctrl.receive_response(
            {
                "request_seq": seq1,
                "tenant_epoch": ctrl.tenant_epoch,
                "tenant_id": tenant_a,
                "resource": "inventory_devices",
                "sort": "display_name",
                "order": "asc",
                "http_status": 200,
                "items": "not-a-list",
            },
            now_ms=100,
        )
        assert doc["state"] == case["expected_state"]
        assert doc["items"] == []
        assert doc["error"]["code"] == case["expected_error_code"]
        assert doc["error"]["reason"] == case["expected_reason"]
    else:
        raise AssertionError(f"unsupported response case kind {kind!r}")


def _nc_record_cases() -> list[dict[str, Any]]:
    return _control("NC-SRT-005-RECORD-AND-FIXTURE-VALIDATION")["cases"]


@pytest.mark.parametrize(
    "case", _nc_record_cases(), ids=[c["case_id"] for c in _nc_record_cases()]
)
def test_negative_control_record_and_fixture_validation(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    kind = case["kind"]

    if kind == "load_fixture":
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "non_synthetic.json"
            path.write_text(json.dumps(case["payload"]), encoding="utf-8")
            with pytest.raises(exc_type) as exc_info:
                sorting_mod.load_fixture(path)
    elif kind == "sort_records":
        resource = case["resource"]
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.sort_records(
                resource,
                case["records"],
                sorting_mod.parse_sort_state(resource, "sort=display_name"),
            )
    elif kind == "build_sort_grid_view_error":
        with pytest.raises(exc_type) as exc_info:
            sorting_mod.build_sort_grid_view(
                resource="catalog_hardware",
                query_or_params="sort=display_name&order=asc",
                records=DATASETS["catalog_hardware"],
                scopes={"catalog:read"},
                http_status=case["http_status"],
                error_code=case["error_code"],
            )
    else:
        raise AssertionError(f"unsupported record/fixture case kind {kind!r}")

    assert exc_info.value.code == case["expected_code"], case["case_id"]
