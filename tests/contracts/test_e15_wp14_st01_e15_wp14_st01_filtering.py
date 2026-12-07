"""Offline contract tests for UAD-E15-WP14-T01-ST01 (#1167).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e15/query/filters/`` against the parent T01 module
(``apps/dashboard/query/filters/e15_wp14_expose_validated_resource_filters_with_url_safe.py``)
and E13-13 API query filters (``services/api/query/filters/query_filters.py``):
  - Empty filter states (None, "", "?", {}, bare route) across all 5 resources
  - Mock URL roundtrips across private user/device and shared catalog planes,
    canonical parameter ordering, UTC offset normalization, slug normalization,
    unverified/conflicting/unknown provenance, and 8-filter boundary
  - Reset and navigation state preservation (pagination reset, chip removal,
    filter reset, Back/Forward history, same-plane & cross-plane compatible
    navigation, and tenant swap cache/cursor purge)
  - Boundary states (ready, empty, loading, slow, error 503/400) & WCAG 2.2 AA
  - Fail-closed negative controls for unsupported filters/operators/values,
    empty filter values, malformed ranges, over-cap/overlong inputs, private
    keys/values in URLs and chips, unsafe paths, invalid view state, cross-tenant
    records, shared-catalog isolation breaches, and access denials.

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


filters_mod = _load_module(
    "e15_wp14_st01_parent_query_filters",
    ROOT / "apps/dashboard/query/filters/e15_wp14_expose_validated_resource_filters_with_url_safe.py",
)
api_query_filters = _load_module(
    "e15_wp14_st01_e13_13_query_filters_ref",
    ROOT / "services/api/query/filters/query_filters.py",
)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "query" / "filters"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-14-query-filters.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "query" / "filters" / "fixtures.json"

CASES_DATA = filters_mod.load_fixture(CASES_PATH)
CONTROLS_DATA = filters_mod.load_fixture(CONTROLS_PATH)
EMPTY_CASES = CASES_DATA["empty_filter_cases"]
ROUNDTRIP_CASES = CASES_DATA["roundtrip_cases"]
RESET_NAV_CASES = CASES_DATA["reset_and_navigation_cases"]
BOUNDARY_CASES = CASES_DATA["boundary_cases"]
CONTROLS = CONTROLS_DATA["controls"]

REQUIRED_CASE_CATEGORIES = frozenset(
    {"empty_filters", "url_roundtrip", "reset_navigation", "boundary_states"}
)
REQUIRED_CONTROL_CATEGORIES = frozenset(
    {
        "unsupported_filters",
        "empty_filter_values",
        "url_and_chip_privacy",
        "plane_and_tenant_isolation",
    }
)
EXCEPTION_MAP: dict[str, type[Exception]] = {
    "ResourceFilterContractError": filters_mod.ResourceFilterContractError,
    "ResourceFilterValidationError": filters_mod.ResourceFilterValidationError,
    "ResourceFilterSecurityError": filters_mod.ResourceFilterSecurityError,
}


def _assert_nonprivate_public_outputs(
    *,
    chips: list[dict[str, Any]] | tuple[Any, ...],
    url_str: str,
    records: list[dict[str, Any]] | None = None,
    label: str,
) -> None:
    chip_dicts = [
        c.to_dict() if isinstance(c, filters_mod.FilterChip) else dict(c)
        for c in chips
    ]
    filters_mod.assert_chips_nonprivate(chip_dicts)
    serialized_chips = json.dumps(chip_dicts)
    for tenant_val in CASES_DATA["tenants"].values():
        assert tenant_val not in serialized_chips, f"{label}: tenant leaked in chips"
        assert tenant_val not in url_str, f"{label}: tenant leaked in URL"
    for forbidden_token in ("tenant_id", "device_id", "serial", "udid", "cursor"):
        assert forbidden_token not in serialized_chips, f"{label}: {forbidden_token} in chips"
        assert forbidden_token not in url_str, f"{label}: {forbidden_token} in URL"
    for chip in chip_dicts:
        assert chip["nonprivate"] is True, label
        assert chip["removable"] is True, label
        assert chip["display_text"], label
        assert chip["remove_aria_label"].startswith("Remove filter "), label
    if records is not None:
        serialized_records = json.dumps(records)
        for tenant_val in CASES_DATA["tenants"].values():
            assert tenant_val not in serialized_records, f"{label}: tenant leaked in projected items"
        shell_security.assert_no_private_keys(records, f"{label}.items")


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1167
        assert payload["work_item"] == "UAD-E15-WP14-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E15-WP14-T01"
        assert payload["parent_issue"] == 1147
        assert payload["contract_version"] == "1.0.0"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    all_cases = [*EMPTY_CASES, *ROUNDTRIP_CASES, *RESET_NAV_CASES, *BOUNDARY_CASES]
    assert all(case.get("synthetic") is True and case["id"] for case in all_cases)
    assert len({case["id"] for case in all_cases}) == len(all_cases)
    assert REQUIRED_CASE_CATEGORIES <= {case["category"] for case in all_cases}

    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in CONTROLS)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)
    assert REQUIRED_CONTROL_CATEGORIES <= {ctrl["category"] for ctrl in CONTROLS}

    readme_text = README_PATH.read_text(encoding="utf-8")
    assert "UAD-E15-WP14-T01-ST01" in readme_text
    assert "#1167" in readme_text
    assert "synthetic" in readme_text.lower()


@pytest.mark.parametrize("case", EMPTY_CASES, ids=[c["id"] for c in EMPTY_CASES])
def test_empty_filter_cases_across_all_resources(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = filters_mod.get_resource_spec(resource)
    tenant_a = CASES_DATA["tenants"]["tenant_a"]

    if case["input_type"] == "url":
        state = filters_mod.parse_resource_url(case["input_value"])
        assert state.resource == resource
    else:
        state = filters_mod.parse_resource_filters(resource, case["input_value"])

    assert state.active_count == case["expected_active_count"]
    assert state.filters_active is case["expected_filters_active"]
    assert state.to_query() == case["expected_query"]
    assert state.to_url() == case["expected_url"]
    assert list(state.chips()) == case["expected_chips"]

    public_dict = state.to_public_dict()
    assert public_dict["cursor_in_url"] is case["expected_cursor_in_url"]
    assert filters_mod.parse_resource_url(state.to_url()) == state

    is_private = spec.plane.value == "private_user_device"
    matched = filters_mod.filter_records(
        resource,
        CASES_DATA["datasets"][resource],
        state,
        active_tenant_id=tenant_a if is_private else None,
    )
    assert [row["item_key"] for row in matched] == case["expected_match_keys"]
    _assert_nonprivate_public_outputs(
        chips=state.chips(),
        url_str=state.to_url(),
        records=matched,
        label=case["id"],
    )


@pytest.mark.parametrize("case", ROUNDTRIP_CASES, ids=[c["id"] for c in ROUNDTRIP_CASES])
def test_mock_url_roundtrip_and_dataset_filtering(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = filters_mod.get_resource_spec(resource)
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    is_private = spec.plane.value == "private_user_device"

    state = filters_mod.parse_resource_filters(resource, case["input_query"])
    assert state.to_query() == case["expected_query"]
    assert state.to_url() == case["expected_url"]

    roundtripped = filters_mod.parse_resource_url(state.to_url())
    assert roundtripped == state
    assert roundtripped.to_query() == case["expected_query"]
    assert roundtripped.to_url() == case["expected_url"]

    actual_filters = [
        {
            "name": item.name,
            "operator": item.operator,
            "value": item.value,
            "value_label": item.value_label,
        }
        for item in roundtripped.filters
    ]
    assert actual_filters == case["expected_filters"]

    actual_chips = [
        {
            "chip_id": chip.chip_id,
            "display_text": chip.display_text,
            "remove_aria_label": chip.remove_aria_label,
        }
        for chip in roundtripped.chips()
    ]
    assert actual_chips == case["expected_chips"]

    view = filters_mod.build_filter_view(
        resource=resource,
        query_or_params=case["input_query"],
        records=CASES_DATA["datasets"][resource],
        current_tenant_id=tenant_a if is_private else None,
        membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
        scopes={spec.required_scope},
    )
    assert view["access"]["status"] == "authorized"
    assert view["url_state"]["query"] == case["expected_query"]
    assert view["url_state"]["url"] == case["expected_url"]
    assert view["url_state"]["cursor_in_url"] is False
    assert view["url_state"]["has_cursor"] is False
    assert view["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    assert [row["item_key"] for row in view["items"]] == case["expected_match_keys"]

    for key, expected_unverified in case["expected_unverified_fields_by_key"].items():
        row = next(item for item in view["items"] if item["item_key"] == key)
        assert row["unverified_fields"] == expected_unverified
        if "compute_opt_in" in row:
            assert row["compute_opt_in"] == "not_opted_in"

    _assert_nonprivate_public_outputs(
        chips=view["chips"],
        url_str=view["url_state"]["url"],
        records=view["items"],
        label=case["id"],
    )


@pytest.mark.parametrize("case", RESET_NAV_CASES, ids=[c["id"] for c in RESET_NAV_CASES])
def test_reset_and_navigation_cases(case: dict[str, Any]) -> None:
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]
    ctrl = filters_mod.FilterSessionController(
        resource=case["initial_resource"],
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read", "catalog:read"},
    )
    applied = ctrl.apply_filters(case["initial_query"])
    assert applied.access.allowed is True

    case_id = case["id"]
    if case_id == "pagination-reset-preserves-filters":
        ctrl.set_cursor(case["cursor_before_reset"])
        ctrl.view_state = filters_mod.parse_view_state(case["view_state"])
        outcome = ctrl.reset_pagination()
        assert ctrl.cursor is case["expected_cursor_after_reset"]
        assert ctrl.view_state["page_size"] == case["expected_default_page_size"]
        assert outcome.cursor_reset is True
        assert outcome.query == case["expected_query"]
        assert [c.display_text for c in outcome.chips] == case["expected_chips"]
    elif case_id == "chip-removal-and-back-forward-history":
        ctrl.set_cursor("synthetic-cursor-page-2")
        removed = ctrl.remove_chip(case["remove_chip_id"])
        assert ctrl.cursor is None
        assert removed.query == case["expected_after_remove_query"]
        assert [c.display_text for c in removed.chips] == case["expected_after_remove_chips"]

        reset_out = ctrl.reset_filters()
        assert reset_out.query == case["expected_after_reset_query"]
        assert reset_out.chips == ()

        back_out = ctrl.navigate_back()
        assert back_out.query == case["expected_after_back_query"]
        assert [c.display_text for c in back_out.chips] == case["expected_after_remove_chips"]

        fwd_out = ctrl.navigate_forward()
        assert fwd_out.query == case["expected_after_forward_query"]
    elif case_id == "authorized-tenant-swap-purges-cache-and-preserves-nonprivate-filters":
        ctrl._private_cache["stale_key"] = {"item_key": "stale"}
        ctrl.set_cursor(case["cursor_before_swap"])
        swap_out = ctrl.swap_tenant(
            tenant_b,
            membership={"status": "active", "tenant_id": tenant_b},
        )
        assert ctrl._private_cache == {}
        assert ctrl.cursor is None
        assert swap_out.access.allowed is True
        assert swap_out.query == case["expected_query"]
        matched = filters_mod.filter_records(
            case["initial_resource"],
            CASES_DATA["datasets"]["tenant_b_devices"],
            swap_out.filters,
            active_tenant_id=tenant_b,
        )
        assert [row["item_key"] for row in matched] == case["expected_match_keys"]
        _assert_nonprivate_public_outputs(
            chips=swap_out.chips,
            url_str=swap_out.url,
            records=matched,
            label=case_id,
        )
    else:
        nav_out = ctrl.navigate(
            case["target_url"],
            carry_compatible_filters=case["carry_compatible_filters"],
        )
        assert nav_out.resource == case["expected_resource"]
        assert nav_out.query == case["expected_query"]
        assert nav_out.cursor_reset is True
        assert list(nav_out.dropped_filters) == case["expected_dropped_filters"]
        if "expected_chips" in case:
            assert [c.display_text for c in nav_out.chips] == case["expected_chips"]
        _assert_nonprivate_public_outputs(
            chips=nav_out.chips,
            url_str=nav_out.url,
            label=case_id,
        )


@pytest.mark.parametrize("case", BOUNDARY_CASES, ids=[c["id"] for c in BOUNDARY_CASES])
def test_boundary_states_and_wcag_semantics(case: dict[str, Any]) -> None:
    resource = case["resource"]
    spec = filters_mod.get_resource_spec(resource)
    is_private = spec.plane.value == "private_user_device"
    tenant_a = CASES_DATA["tenants"]["tenant_a"]

    view = filters_mod.build_filter_view(
        resource=resource,
        query_or_params=case["query"],
        records=CASES_DATA["datasets"][resource],
        current_tenant_id=tenant_a if is_private else None,
        membership=case["membership"],
        scopes=set(case["scopes"]),
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    assert view["access"]["status"] == case["expected_access"]
    assert view["boundary"]["status"] == case["expected_boundary"]
    assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"]
    assert view["boundary"]["aria_busy"] is case["expected_aria_busy"]
    assert len(view["items"]) == case["expected_item_count"]
    assert len(view["filters"]) == case["expected_active_count"]
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    assert view["capabilities"] == {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }
    _assert_nonprivate_public_outputs(
        chips=view["chips"],
        url_str=view["url_state"]["url"],
        records=view["items"],
        label=case["id"],
    )


@pytest.mark.parametrize("ctrl", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_negative_controls_fail_closed(ctrl: dict[str, Any]) -> None:
    op = ctrl["operation"]
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    tenant_b = CASES_DATA["tenants"]["tenant_b"]

    if op == "parse_resource_filters":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.parse_resource_filters(ctrl["resource"], ctrl["input_query"])
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "parse_resource_filters_overlong_value":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        overlong = {ctrl["key"]: "a" * ctrl["length"]}
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.parse_resource_filters(ctrl["resource"], overlong)
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "parse_resource_filters_overlong_query":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        overlong_query = "?vendor=" + ("a" * (ctrl["length"] - len("?vendor=")))
        assert len(overlong_query) == ctrl["length"]
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.parse_resource_filters(ctrl["resource"], overlong_query)
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "parse_resource_filters_variants":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        for variant in ctrl["variants"]:
            with pytest.raises(exc_cls) as exc_info:
                filters_mod.parse_resource_filters(ctrl["resource"], variant["input_query"])
            assert exc_info.value.code == ctrl["expected"]["code"], variant["id"]
            assert tenant_a not in exc_info.value.message
            assert "aa:bb:cc:dd:ee:ff" not in exc_info.value.message

    elif op == "parse_resource_url_variants":
        for variant in ctrl["variants"]:
            exc_cls = EXCEPTION_MAP[variant["error_type"]]
            with pytest.raises(exc_cls) as exc_info:
                filters_mod.parse_resource_url(variant["url"])
            assert exc_info.value.code == variant["code"], variant["id"]

    elif op == "assert_chips_nonprivate_variants":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        for variant in ctrl["variants"]:
            with pytest.raises(exc_cls):
                filters_mod.assert_chips_nonprivate([variant["chip"]])

    elif op == "parse_view_state_variants":
        for variant in ctrl["variants"]:
            exc_cls = EXCEPTION_MAP[variant["error_type"]]
            with pytest.raises(exc_cls) as exc_info:
                filters_mod.parse_view_state(variant["params"])
            assert exc_info.value.code == variant["code"], variant["id"]

    elif op == "filter_records_cross_tenant":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        state = filters_mod.parse_resource_filters(ctrl["resource"], ctrl["query"])
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.filter_records(
                ctrl["resource"],
                [CASES_DATA["datasets"]["cross_tenant_device"]],
                state,
                active_tenant_id=CASES_DATA["tenants"][ctrl["active_tenant"]],
            )
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "evaluate_resource_access_shared_with_tenant":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        with pytest.raises(exc_cls) as exc_info:
            filters_mod.evaluate_resource_access(
                ctrl["resource"],
                current_tenant_id=CASES_DATA["tenants"][ctrl["tenant"]],
                scopes=set(ctrl["scopes"]),
            )
        assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "filter_records_unit_in_shared_catalog":
        exc_cls = EXCEPTION_MAP[ctrl["expected"]["error_type"]]
        empty_state = filters_mod.parse_resource_filters(ctrl["resource"], "")
        for bad_record in ctrl["bad_records"]:
            with pytest.raises(exc_cls) as exc_info:
                filters_mod.filter_records(ctrl["resource"], [bad_record], empty_state)
            assert exc_info.value.code == ctrl["expected"]["code"]

    elif op == "build_filter_view_denied_variants":
        expected = ctrl["expected"]
        for variant in ctrl["variants"]:
            view = filters_mod.build_filter_view(
                resource=ctrl["resource"],
                query_or_params=ctrl["query"],
                records=CASES_DATA["datasets"][ctrl["resource"]],
                current_tenant_id=tenant_a,
                membership=variant["membership"],
                scopes=set(variant["scopes"]),
            )
            assert view["access"]["status"] == expected["expected_access"], variant["id"]
            assert view["access"]["code"] == variant["expected_denial_code"], variant["id"]
            assert view["boundary"]["status"] == expected["expected_boundary"], variant["id"]
            assert (
                view["boundary"]["announcement"]["aria_live"]
                == expected["expected_politeness"]
            ), variant["id"]
            assert view["boundary"]["aria_busy"] is expected["expected_aria_busy"], variant["id"]
            assert view["items"] == expected["expected_items"], variant["id"]
            assert view["chips"] == expected["expected_chips"], variant["id"]
            assert view["filters"] == expected["expected_filters"], variant["id"]
            assert view["available_filters"] == expected["expected_available_filters"], variant["id"]

    elif op == "controller_swap_tenant_revoked":
        session = filters_mod.FilterSessionController(
            resource=ctrl["resource"],
            tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes={"tenant:read"},
        )
        session.apply_filters(ctrl["initial_query"])
        session.set_cursor("synthetic-cursor-before-revoked-swap")
        swap_out = session.swap_tenant(
            CASES_DATA["tenants"][ctrl["target_tenant"]],
            membership={
                "status": ctrl["target_membership_status"],
                "tenant_id": tenant_b,
            },
        )
        assert session.cursor is ctrl["expected"]["cursor_after_swap"]
        assert swap_out.access.allowed is ctrl["expected"]["allowed"]
        assert swap_out.access.code == ctrl["expected"]["code"]
        assert list(swap_out.chips) == ctrl["expected"]["chips"]

    elif op == "controller_error_paths":
        session = filters_mod.FilterSessionController(
            resource=ctrl["resource"],
            tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes={"tenant:read"},
        )
        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            session.navigate_back()
        assert exc_info.value.code == ctrl["expected"]["no_previous_history_code"]

        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            session.navigate_forward()
        assert exc_info.value.code == ctrl["expected"]["no_forward_history_code"]

        session.apply_filters(ctrl["initial_query"])
        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            session.remove_chip(ctrl["unknown_chip_id"])
        assert exc_info.value.code == ctrl["expected"]["unknown_chip_code"]

    elif op == "resource_mismatch_and_error_catalog":
        mismatched_state = filters_mod.parse_resource_filters(ctrl["state_resource"], "")
        with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
            filters_mod.filter_records(
                ctrl["resource"],
                CASES_DATA["datasets"][ctrl["resource"]],
                mismatched_state,
            )
        assert exc_info.value.code == ctrl["expected"]["resource_mismatch_code"]

        with pytest.raises(filters_mod.ResourceFilterSecurityError) as exc_info:
            filters_mod._error_for(500, "UAD_NONEXISTENT_CODE")
        assert exc_info.value.code == ctrl["expected"]["unknown_error_code"]

        with pytest.raises(filters_mod.ResourceFilterSecurityError) as exc_info:
            filters_mod._error_for(200, "UAD_DEPENDENCY_UNAVAILABLE")
        assert exc_info.value.code == ctrl["expected"]["ambiguous_error_mapping"]

    else:
        raise AssertionError(f"Unhandled negative control operation: {op}")


def test_e13_13_api_query_filters_alignment_and_contract_sync() -> None:
    params = {
        "observed_at_after": "2026-01-01T00:00:00Z",
        "observed_at_before": "2026-01-02T00:00:00Z",
        "category": "hardware",
        "status": "active",
        "source": "boinc",
    }
    api_parsed = api_query_filters.parse_filters(params)
    ui_parsed = filters_mod.parse_resource_filters("inventory_observations", params)
    assert [
        (f.name, f.operator, f.value) for f in ui_parsed.filters
    ] == [
        (f.name, f.operator, f.value) for f in api_parsed.filters
    ]

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert filters_mod.render_resource_table() in doc_text
    assert filters_mod.render_grammar_table() in doc_text
    assert filters_mod.render_boundary_table() in doc_text
