"""Offline tests for validated resource filters with URL-safe nonprivate state (E15-14, #1147).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- URL roundtrip across private and shared-catalog resources (including empty
  filter state, parameter-order invariance, and UTC offset normalization);
- unsupported/empty filters, unknown operators, malformed ranges, duplicate
  parameters, over-cap filters, and path traversal failing closed;
- URL and filter-chip privacy: private keys, UUIDs, emails, MACs, opaque
  handles, and private key:value prefixes rejected fail closed and never
  exposed in chips or URLs;
- preservation of selected filter meaning across pagination resets, filter
  resets, chip removal, back/forward history navigation, and cross-resource
  navigation;
- tenant isolation, shared-catalog plane isolation, WCAG 2.2 AA semantics,
  passive-only capabilities, E13-13 API grammar alignment, and contract doc sync.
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

MODULE_NAME = "e15_wp14_expose_validated_resource_filters_with_url_safe"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


filters_mod = _load_module(MODULE_NAME, MODULE_PATH)
api_query_filters = _load_module(
    "e13_13_api_query_filters_ref",
    ROOT / "services/api/query/filters/query_filters.py",
)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-14-query-filters.md"


def _fixture() -> dict:
    return filters_mod.load_fixture(FIXTURE_PATH)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_roundtrip_cases_and_dataset_filtering() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]

    for case in fixture["roundtrip_cases"]:
        resource = case["resource"]
        spec = filters_mod.get_resource_spec(resource)
        state = filters_mod.parse_resource_filters(resource, case["input_query"])

        assert state.to_query() == case["expected_query"], case["id"]
        assert state.to_url() == case["expected_url"], case["id"]

        # Full URL roundtrip must preserve exact filter objects, labels, and chips.
        roundtripped = filters_mod.parse_resource_url(state.to_url())
        assert roundtripped == state, case["id"]
        assert roundtripped.to_query() == case["expected_query"], case["id"]
        assert roundtripped.chips() == state.chips(), case["id"]

        actual_filters = [
            {
                "name": item.name,
                "operator": item.operator,
                "value": item.value,
                "value_label": item.value_label,
            }
            for item in roundtripped.filters
        ]
        assert actual_filters == case["expected_filters"], case["id"]
        assert [c.display_text for c in roundtripped.chips()] == case["expected_chips"], case["id"]

        records = fixture["datasets"][resource]
        active_tenant = (
            tenant_a if spec.plane.value == "private_user_device" else None
        )
        matched = filters_mod.filter_records(
            resource,
            records,
            roundtripped,
            active_tenant_id=active_tenant,
        )
        assert [r["item_key"] for r in matched] == case["expected_match_keys"], case["id"]


def test_empty_and_none_filter_states() -> None:
    for resource in filters_mod.RESOURCE_SPECS:
        for empty_input in (None, "", "?", {}):
            state = filters_mod.parse_resource_filters(resource, empty_input)
            assert state.active_count == 0
            assert state.filters_active is False
            assert state.to_query() == ""
            assert state.chips() == ()
            roundtripped = filters_mod.parse_resource_url(state.to_url())
            assert roundtripped == state


def test_rejection_cases_fail_closed() -> None:
    fixture = _fixture()
    for case in fixture["rejection_cases"]:
        with pytest.raises(filters_mod.ResourceFilterContractError) as exc_info:
            filters_mod.parse_resource_filters(case["resource"], case["input_query"])
        assert exc_info.value.code == case["expected_error"], case["id"]
        # Error messages must never echo raw UUIDs or private tokens.
        assert fixture["tenants"]["tenant_a"] not in exc_info.value.message
        assert "aa:bb:cc:dd:ee:ff" not in exc_info.value.message


def test_path_traversal_and_invalid_urls_rejected() -> None:
    for bad_url in (
        "/inventory/../etc/passwd",
        "https://example.invalid/inventory/devices",
        "/inventory/devices#tenant=abc",
        "/inventory/devices/dev_0123456789abcdef0123456789abcdef",
        "/inventory/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "/unknown/resource",
    ):
        with pytest.raises(filters_mod.ResourceFilterContractError):
            filters_mod.parse_resource_url(bad_url)


def test_chips_never_leak_tenant_or_raw_identifiers() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]

    for case in fixture["roundtrip_cases"]:
        resource = case["resource"]
        spec = filters_mod.get_resource_spec(resource)
        is_private = spec.plane.value == "private_user_device"
        view = filters_mod.build_filter_view(
            resource=resource,
            query_or_params=case["input_query"],
            records=fixture["datasets"][resource],
            current_tenant_id=tenant_a if is_private else None,
            membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
            scopes={spec.required_scope},
        )
        filters_mod.assert_chips_nonprivate(view["chips"])
        serialized_chips = json.dumps(view["chips"])
        serialized_url_str = view["url_state"]["url"]
        for forbidden in (tenant_a, "tenant_id", "device_id", "serial", "cursor"):
            assert forbidden not in serialized_chips
            assert forbidden not in serialized_url_str
        assert view["url_state"]["cursor_in_url"] is False
        for chip in view["chips"]:
            assert chip["nonprivate"] is True
            assert chip["removable"] is True
            assert chip["display_text"]
            assert chip["remove_aria_label"].startswith("Remove filter ")

    # Direct negative control on assert_chips_nonprivate
    for bad_chip in (
        {"chip_id": "x", "tenant_id": tenant_a, "display_text": "bad"},
        {"chip_id": "x", "display_text": f"Tenant {tenant_a}"},
        {"chip_id": "x", "display_text": "Device dev_0123456789abcdef0123456789abcdef"},
        {"chip_id": "x", "display_text": "serial:example-123"},
        {"chip_id": "x", "display_text": "user@example.com"},
    ):
        with pytest.raises(filters_mod.ResourceFilterSecurityError):
            filters_mod.assert_chips_nonprivate([bad_chip])


def test_reset_and_navigation_preserve_selected_filter_meaning() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    ctrl = filters_mod.FilterSessionController(
        resource="inventory_devices",
        tenant_id=tenant_a,
        membership=membership,
        scopes={"tenant:read", "catalog:read"},
    )
    applied = ctrl.apply_filters(
        "?platform=macos&status=offline&source=boinc&observed_at_after=2026-03-01T02:00:00%2B02:00"
    )
    assert applied.filters.active_count == 4
    expected_chips = [c.to_dict() for c in applied.chips]
    expected_query = applied.query

    # 1. Pagination reset resets cursor while preserving selected filter meaning & chips.
    ctrl.set_cursor("opaque-cursor-page-2")
    ctrl.view_state = filters_mod.parse_view_state({"sort": "vendor", "order": "desc", "page_size": 50})
    after_page_reset = ctrl.reset_pagination()
    assert ctrl.cursor is None
    assert after_page_reset.cursor_reset is True
    assert after_page_reset.query == expected_query
    assert [c.to_dict() for c in after_page_reset.chips] == expected_chips

    # 2. Removing one chip preserves remaining filter meanings and resets cursor.
    ctrl.set_cursor("opaque-cursor-page-3")
    after_chip_remove = ctrl.remove_chip("platform:eq:macos")
    assert ctrl.cursor is None
    assert after_chip_remove.filters.active_count == 3
    remaining_names = [f.name for f in after_chip_remove.filters.filters]
    assert remaining_names == ["observed_at", "source", "status"]
    assert after_chip_remove.chips[2].display_text == "Device status: Offline (stale)"

    # Unknown chip removal fails closed without mutating current state.
    with pytest.raises(filters_mod.ResourceFilterValidationError) as exc_info:
        ctrl.remove_chip("platform:eq:linux")
    assert exc_info.value.code == "unknown_chip"
    assert ctrl.filter_state.active_count == 3

    # 3. Resetting filters clears active filters & cursor, and Back navigation restores exact meaning.
    ctrl.set_cursor("opaque-cursor-page-4")
    after_reset = ctrl.reset_filters()
    assert ctrl.cursor is None
    assert after_reset.filters.active_count == 0
    assert after_reset.chips == ()
    assert after_reset.query == ""

    restored = ctrl.navigate_back()
    assert restored.resource == "inventory_devices"
    assert restored.filters.active_count == 3
    assert restored.chips[2].display_text == "Device status: Offline (stale)"
    assert restored.query == after_chip_remove.query

    forwarded = ctrl.navigate_forward()
    assert forwarded.filters.active_count == 0


def test_cross_resource_and_cross_plane_navigation() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    ctrl = filters_mod.FilterSessionController(
        resource="inventory_devices",
        tenant_id=tenant_a,
        membership=membership,
        scopes={"tenant:read", "catalog:read"},
    )
    ctrl.apply_filters(
        "?management=unmanaged&provenance=unverified&source=boinc&observed_at_after=2026-01-01T00:00:00Z"
    )

    # Navigate to inventory_observations carrying compatible filters:
    # provenance, source, observed_at are preserved; management is dropped cleanly.
    nav_obs = ctrl.navigate("/inventory/observations", carry_compatible_filters=True)
    assert nav_obs.resource == "inventory_observations"
    assert [f.name for f in nav_obs.filters.filters] == ["observed_at", "provenance", "source"]
    assert nav_obs.dropped_filters == (
        {"name": "management", "operator": "eq", "reason": "unsupported_on_target_resource"},
    )
    assert nav_obs.cursor_reset is True

    # Navigate to inventory_installations -> catalog_software across planes:
    # private/non-catalog filters never leak across plane; compatible enum platform=linux survives.
    ctrl.navigate("/inventory/software?platform=linux&profile_kind=work&source=osquery")
    nav_sw = ctrl.navigate("/catalog/software", carry_compatible_filters=True)
    assert nav_sw.resource == "catalog_software"
    assert [f.name for f in nav_sw.filters.filters] == ["platform"]
    assert nav_sw.filters.filters[0].value_label == "Linux"
    assert {d["name"] for d in nav_sw.dropped_filters} == {"profile_kind", "source"}
    filters_mod.assert_chips_nonprivate(nav_sw.chips)


def test_tenant_isolation_and_fail_closed_boundaries() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]

    for case in fixture["boundary_cases"]:
        resource = case["resource"]
        spec = filters_mod.get_resource_spec(resource)
        is_private = spec.plane.value == "private_user_device"
        view = filters_mod.build_filter_view(
            resource=resource,
            query_or_params=case["query"],
            records=fixture["datasets"][resource],
            current_tenant_id=tenant_a if is_private else None,
            membership=case["membership"],
            scopes=set(case["scopes"]),
            loading=case["loading"],
            elapsed_ms=case["elapsed_ms"],
            http_status=case["http_status"],
            error_code=case.get("error_code"),
        )
        assert view["access"]["status"] == case["expected_access"], case["id"]
        assert view["boundary"]["status"] == case["expected_boundary"], case["id"]
        assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"], case["id"]
        assert view["boundary"]["aria_busy"] is case["expected_aria_busy"], case["id"]
        assert len(view["items"]) == case["expected_item_count"], case["id"]

        if case["expected_access"] == "denied":
            assert view["access"]["code"] == case["expected_denial_code"], case["id"]
            assert view["chips"] == []
            assert view["filters"] == []
            assert view["available_filters"] == []
            assert view["items"] == []

        # Every view satisfies WCAG 2.2 AA and passive-only boundary.
        assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
        assert view["capabilities"] == {
            "read_only": True,
            "passive_only": True,
            "compute_opt_in_required": True,
            "actions": [],
        }

    # Cross-tenant record injection fails closed.
    state = filters_mod.parse_resource_filters("inventory_devices", "?platform=linux")
    with pytest.raises(filters_mod.ResourceFilterSecurityError) as exc_info:
        filters_mod.filter_records(
            "inventory_devices",
            [fixture["datasets"]["cross_tenant_device"]],
            state,
            active_tenant_id=tenant_a,
        )
    assert exc_info.value.code == "cross_tenant_record"

    # Shared catalog rejects tenant context & unit records.
    with pytest.raises(filters_mod.ResourceFilterSecurityError) as exc_info:
        filters_mod.evaluate_resource_access(
            "catalog_hardware",
            current_tenant_id=tenant_a,
            scopes={"catalog:read"},
        )
    assert exc_info.value.code == "tenant_context_on_shared_catalog"

    with pytest.raises(filters_mod.ResourceFilterSecurityError) as exc_info:
        filters_mod.filter_records(
            "catalog_hardware",
            [{"item_key": "bad", "tenant_id": tenant_a, "category": "cpu"}],
            filters_mod.parse_resource_filters("catalog_hardware", ""),
        )
    assert exc_info.value.code == "unit_record_in_shared_catalog"

    # Tenant swap purges cursor and re-authorizes fail-closed for unauthorized tenant.
    ctrl = filters_mod.FilterSessionController(
        resource="inventory_devices",
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes={"tenant:read"},
    )
    ctrl.apply_filters("?platform=linux")
    ctrl.set_cursor("opaque-cursor-t1")
    swap_out = ctrl.swap_tenant(
        tenant_b,
        membership={"status": "revoked", "tenant_id": tenant_b},
    )
    assert ctrl.cursor is None
    assert swap_out.access.allowed is False
    assert swap_out.chips == ()


def test_e13_13_api_query_filters_alignment() -> None:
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


def test_contract_doc_tables_and_links_in_sync() -> None:
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "RESOURCE TABLE") == filters_mod.render_resource_table()
    assert _block(text, "GRAMMAR TABLE") == filters_mod.render_grammar_table()
    assert _block(text, "BOUNDARY TABLE") == filters_mod.render_boundary_table()

    fixture = _fixture()
    for case in fixture["roundtrip_cases"]:
        assert case["id"] in text
    for case in fixture["boundary_cases"]:
        assert case["id"] in text
