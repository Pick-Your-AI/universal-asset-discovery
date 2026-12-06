"""Offline tests for responsive information and action preservation (E15-20, #1153).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement in UAD-E15-WP20-T01:
- Agreed mobile (320/375 px), tablet (640/768 px), desktop (1024/1280/1440 px)
  widths and 100%-400% text zoom reflow;
- No critical action hidden, unscrollable, obscured, hover-only, or undersized;
- Information, source lineage, passive-only markers, compute opt-in separation,
  and unverified/conflicting/unknown provenance preserved without color-only
  encoding;
- Long labels wrap or offer keyboard/touch-accessible full-text disclosure;
- Wide comparisons (hardware-compare, software-compare) offer accessible
  alternatives (stacked_cards, column_switcher, scoped_scroll_region);
- Touch and keyboard interaction parity, zero focus traps, tenant-switch purge,
  three-collections isolation, boundary states, and contract doc sync.
"""

from __future__ import annotations

import copy
import importlib.util
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MODULE_NAME = "e15_wp20_preserve_information_and_actions_at_agreed_mobil_model"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


responsive = _load_module(MODULE_NAME, MODULE_PATH)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-20-responsive-layout.md"


def _fixture() -> dict:
    return responsive.load_fixture(FIXTURE_PATH)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_viewport_and_text_zoom_classification() -> None:
    fixture = _fixture()
    for case in fixture["viewport_cases"]:
        if "expected_error" in case:
            with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
                responsive.classify_breakpoint(
                    case["width_px"],
                    case["height_px"],
                    case["text_zoom_pct"],
                )
            assert exc_info.value.code == case["expected_error"], case["id"]
            continue

        result = responsive.classify_breakpoint(
            case["width_px"],
            case["height_px"],
            case["text_zoom_pct"],
        )
        assert result["base_breakpoint"] == case["expected_base"], case["id"]
        assert result["effective_breakpoint"] == case["expected_effective"], case["id"]
        assert result["reflow_required"] is case["expected_reflow"], case["id"]

    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        responsive.classify_breakpoint(375, 255, 100)
    assert exc_info.value.code == "unsupported_viewport_height"


def test_layout_cases_preserve_critical_actions_and_information() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    for case in fixture["layout_cases"]:
        result = responsive.evaluate_responsive_layout(
            case["view_id"],
            case["snapshot"],
            current_tenant_id=tenant_a if case["use_tenant"] else None,
            membership=membership if case["use_tenant"] else None,
            scopes=case["scopes"],
        )
        assert result["passed"] is case["expected_passed"], (case["id"], result["violations"])
        assert list(result["violations"]) == case["expected_violations"], case["id"]
        assert result["capabilities"] == responsive.PASSIVE_CAPABILITIES


def test_layout_rejects_broken_landmarks_prechecked_optin_and_missing_trigger() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    base_inventory = copy.deepcopy(fixture["layout_cases"][0]["snapshot"])
    broken_a11y = copy.deepcopy(shell_a11y.a11y_contract())
    broken_a11y["skip_link"]["first_focusable"] = False
    base_inventory["shell_a11y"] = broken_a11y
    del base_inventory["actions"]["inventory-more-actions"]
    res = responsive.evaluate_responsive_layout(
        "device-inventory",
        base_inventory,
        current_tenant_id=tenant_a,
        membership=membership,
        scopes=["tenant:read"],
    )
    assert res["passed"] is False
    assert "shell_skip_link" in res["violations"]
    assert "overflow_menu_trigger_missing" in res["violations"]

    consent_snap = copy.deepcopy(fixture["layout_cases"][1]["snapshot"])
    consent_snap["preserved_info"]["compute_opt_in_unchecked_default"]["checked"] = True
    consent_res = responsive.evaluate_responsive_layout(
        "consent-interface",
        consent_snap,
        current_tenant_id=tenant_a,
        membership=membership,
        scopes=["consent:read"],
    )
    assert consent_res["passed"] is False
    assert "compute_opt_in_prechecked_forbidden" in consent_res["violations"]


def test_long_label_handling_positive_and_negative_cases() -> None:
    fixture = _fixture()
    for case in fixture["long_label_cases"]:
        result = responsive.evaluate_long_label(case["spec"])
        assert result["passed"] is case["expected_passed"], (case["id"], result["violations"])
        assert list(result["violations"]) == case["expected_violations"], case["id"]

    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        responsive.evaluate_long_label(
            {
                "text": "Example device aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "width_px": 320,
                "wrap_policy": "wrap",
            }
        )
    assert exc_info.value.code == "private_value_in_layout"


def test_wide_comparisons_offer_accessible_alternatives() -> None:
    fixture = _fixture()
    for case in fixture["wide_comparison_cases"]:
        result = responsive.evaluate_wide_comparison(
            case["view_id"],
            case["spec"],
            scopes=["catalog:read"],
        )
        assert result["passed"] is case["expected_passed"], (case["id"], result["violations"])
        assert list(result["violations"]) == case["expected_violations"], case["id"]

    # Shared catalog comparison rejects unit-specific fields and tenant context.
    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        responsive.evaluate_wide_comparison(
            "software-compare",
            fixture["wide_comparison_cases"][1]["spec"],
            scopes=["catalog:read"],
            shared_record={"serial_number": "EXAMPLE-SERIAL-0001"},
        )
    assert exc_info.value.code == "unit_record_in_shared_catalog"


def test_keyboard_and_touch_interactions_and_escape_recovery() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    inv_session = responsive.ResponsiveInteractionSession(
        view_id="device-inventory",
        width_px=320,
        height_px=568,
        text_zoom_pct=200,
        controls=fixture["interaction_controls"]["mobile_inventory_controls"],
        current_tenant_id=tenant_a,
        membership=membership,
        scopes=["tenant:read"],
    )
    snap = inv_session.snapshot()
    assert snap["active_control_id"] == "skip-to-main-content"
    assert snap["viewport"]["effective_breakpoint"] == "mobile"

    # Tab to overflow trigger, Enter opens overflow menu, Tab focuses Clear filters, Escape restores focus.
    inv_session.press_key("Tab")  # nav-drawer-trigger
    snap = inv_session.press_key("Space")  # opens drawer
    assert snap["drawer_open"] is True
    snap = inv_session.press_key("Escape")
    assert snap["drawer_open"] is False
    assert snap["active_control_id"] == "nav-drawer-trigger"

    inv_session.press_key("Tab")  # overflow-trigger
    snap = inv_session.press_key("Enter")
    assert snap["overflow_menu_open"] is True
    snap = inv_session.press_key("Tab")
    assert snap["active_control_id"] == "clear-filters-btn"
    snap = inv_session.press_key("Escape")
    assert snap["overflow_menu_open"] is False
    assert snap["active_control_id"] == "overflow-trigger"
    assert snap["focus_trapped"] is False

    snap = inv_session.press_key("Home")
    assert snap["active_control_id"] == "skip-to-main-content"
    snap = inv_session.press_key("End")
    assert snap["active_control_id"] == "hover-only-btn"
    snap = inv_session.press_key("Shift+Tab")
    assert snap["active_control_id"] == "undersized-legacy-btn"

    # Touch tap on undersized target or hover-only target fails closed.
    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        inv_session.touch_interact("tap", "undersized-legacy-btn")
    assert exc_info.value.code == "touch_target_too_small"

    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        inv_session.touch_interact("tap", "hover-only-btn")
    assert exc_info.value.code == "hover_only_action_forbidden"

    # Comparison session: keyboard arrows, touch tap mode switch, and swipe with button fallback.
    cmp_session = responsive.ResponsiveInteractionSession(
        view_id="hardware-compare",
        width_px=768,
        height_px=1024,
        text_zoom_pct=100,
        controls=fixture["interaction_controls"]["compare_controls"],
        comparison_mode="scoped_scroll_region",
        available_comparison_modes=("scoped_scroll_region", "stacked_cards", "column_switcher"),
        scopes=["catalog:read"],
    )
    snap = cmp_session.touch_interact("swipe_region", "compare-scroll-region")
    assert snap["scroll_offset_px"] == 120
    snap = cmp_session.press_key("ArrowLeft")
    assert snap["scroll_offset_px"] == 0
    snap = cmp_session.touch_interact("tap", "compare-mode-btn")
    assert snap["comparison_mode"] == "stacked_cards"

    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        cmp_session.touch_interact("swipe_region", "swipe-only-region")
    assert exc_info.value.code == "swipe_without_single_pointer_alternative"


def test_three_collections_isolation_and_tenant_switch_purge() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]

    # Cross-tenant row in private view fails closed.
    bad_snap = copy.deepcopy(fixture["layout_cases"][0]["snapshot"])
    bad_snap["rows"] = [{"tenant_id": tenant_b, "label": "Foreign Node"}]
    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        responsive.evaluate_responsive_layout(
            "device-inventory",
            bad_snap,
            current_tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes=["tenant:read"],
        )
    assert exc_info.value.code == "cross_tenant_record"

    # Shared catalog rejects tenant context.
    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        responsive.authorize_view_access(
            "hardware-compare",
            current_tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes=["catalog:read"],
        )
    assert exc_info.value.code == "tenant_context_on_shared_catalog"

    # Tenant switch purges cached items and denies unauthorized tenant B.
    session = responsive.ResponsiveInteractionSession(
        view_id="device-inventory",
        width_px=375,
        controls=fixture["interaction_controls"]["mobile_inventory_controls"],
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
    )
    denied = session.switch_tenant(
        tenant_b,
        membership={"status": "revoked", "tenant_id": tenant_b},
        scopes=["tenant:read"],
    )
    assert denied["allowed"] is False
    assert denied["code"] == "membership_revoked"
    assert denied["cached_items_cleared"] is True
    assert denied["politeness"] == "assertive"
    assert session.snapshot()["cached_items_count"] == 0


def test_boundary_states_and_contract_doc_sync() -> None:
    fixture = _fixture()
    for case in fixture["boundary_cases"]:
        res = responsive.evaluate_boundary_state(
            loading=case.get("loading", False),
            elapsed_ms=case.get("elapsed_ms", 0),
            http_status=case.get("http_status"),
            code=case.get("code"),
            item_count=case.get("item_count", 0),
            width_px=case["width_px"],
            text_zoom_pct=case["text_zoom_pct"],
        )
        assert res["boundary"] == case["expected_boundary"], case["id"]
        assert res["aria_live"] == case["expected_aria_live"], case["id"]
        assert res["aria_busy"] is case["expected_aria_busy"], case["id"]
        assert res["recovery_action_accessible"] is True, case["id"]
        if "expected_retryable" in case:
            assert res["retryable"] is case["expected_retryable"], case["id"]

    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        responsive.evaluate_boundary_state(http_status=404, code="UAD_AUTH_FORBIDDEN")
    assert exc_info.value.code == "ambiguous_error_mapping"

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc_text, "BREAKPOINT TABLE") == responsive.render_breakpoint_table()
    assert _block(doc_text, "VIEW TABLE") == responsive.render_view_table()


def test_shared_compare_full_layout_and_private_text_rejection() -> None:
    fixture = _fixture()
    hw_compare_spec = fixture["wide_comparison_cases"][0]["spec"]
    snapshot = {
        "width_px": 375,
        "height_px": 667,
        "text_zoom_pct": 100,
        "page_horizontal_overflow": False,
        "text_clipped": False,
        "overlap_detected": False,
        "actions": {
            "swap_revisions": {"label": "Swap revisions", "hidden": False, "scrollable_into_view": True, "clipped": False, "obscured": False, "width_px": 48, "height_px": 44, "spacing_px": 8, "hover_only": False, "keyboard_reachable": True, "touch_reachable": True},
            "filter_differences": {"label": "Show differences only", "hidden": False, "scrollable_into_view": True, "clipped": False, "obscured": False, "width_px": 48, "height_px": 44, "spacing_px": 8, "hover_only": False, "keyboard_reachable": True, "touch_reachable": True},
            "inspect_revision_evidence": {"label": "Inspect revision evidence", "hidden": False, "scrollable_into_view": True, "clipped": False, "obscured": False, "width_px": 48, "height_px": 44, "spacing_px": 8, "hover_only": False, "keyboard_reachable": True, "touch_reachable": True},
            "switch_compare_presentation": {"label": "Switch comparison view", "hidden": False, "scrollable_into_view": True, "clipped": False, "obscured": False, "width_px": 48, "height_px": 44, "spacing_px": 8, "hover_only": False, "keyboard_reachable": True, "touch_reachable": True},
        },
        "preserved_info": {
            "left_revision_identity": {"visible_at_breakpoint": True, "clipped": False, "text": "Example CPU Family X1 Rev A0"},
            "right_revision_identity": {"visible_at_breakpoint": True, "clipped": False, "text": "Example CPU Family X1 Rev B1"},
            "specification_value_and_unit": {"visible_at_breakpoint": True, "clipped": False, "text": "3.4 GHz vs 3.8 GHz"},
            "verification_status": {"visible_at_breakpoint": True, "clipped": False, "provenance_status": "unknown", "non_color_only": True, "text": "Unknown [?]"},
            "disputed_claims": {"visible_at_breakpoint": True, "clipped": False, "provenance_status": "conflicting", "non_color_only": True, "text": "Conflicting sources [!]"},
            "source_lineage": {"visible_at_breakpoint": True, "clipped": False, "text": "Vendor datasheet reference"},
        },
        "wide_comparison": hw_compare_spec,
    }
    res = responsive.evaluate_responsive_layout(
        "hardware-compare",
        snapshot,
        scopes=["catalog:read"],
    )
    assert res["passed"] is True, res["violations"]
    assert res["wide_comparison"]["active_mode"] == "stacked_cards"

    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        responsive.assert_non_private_text("Device dev_1234abcd99990000")
    assert exc_info.value.code == "private_handle_in_layout"

    with pytest.raises(responsive.ResponsiveLayoutError) as exc_info:
        responsive.assert_non_private_text("serial:EXAMPLE-001")
    assert exc_info.value.code == "private_token_in_layout"
