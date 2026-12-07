"""Offline contract tests for UAD-E15-WP20-T01-ST01 (#1179).

Exercises every synthetic fixture case and negative control at
``tests/fixtures/uad/e15/responsive/layout/`` against the parent T01 module
(``apps/dashboard/responsive/layout/e15_wp20_preserve_information_and_actions_at_agreed_mobil_model.py``),
covering:
  - Agreed mobile (320/375 px), tablet (640/768 px), and desktop (1024/1280/1440 px)
    viewport widths and 100%-400% text zoom reflow (WCAG 2.2 AA 1.4.10)
  - Critical action and information preservation across all 7 views and all three
    collections (``user_data``, ``hardware_catalog``, ``software_catalog``),
    including overflow triggers, target size >= 44 px, spacing >= 8 px,
    non-color-only unverified/conflicting/unknown provenance, passive-only
    capabilities, and unchecked-by-default compute opt-in
  - Long label wrapping and keyboard/touch-accessible full-text disclosures
  - Wide comparison alternatives (``stacked_cards``, ``column_switcher``,
    ``scoped_scroll_region``, desktop ``table``) without dropped columns/statuses
  - Touch and keyboard interaction parity, Escape focus recovery, zero focus
    traps, tenant-switch cache purge, and boundary states
  - Fail-closed negative controls across viewports, layouts, long labels, wide
    comparisons, interactions, three-collections isolation, boundaries, and
    synthetic fixture validation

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
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

MODEL_MODULE_NAME = "e15_wp20_preserve_information_and_actions_at_agreed_mobil_model"
MODEL_MODULE_PATH = (
    ROOT
    / "apps"
    / "dashboard"
    / "responsive"
    / "layout"
    / f"{MODEL_MODULE_NAME}.py"
)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


responsive_mod = _load_module(MODEL_MODULE_NAME, MODEL_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "responsive" / "layout"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "responsive" / "layout" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-20-responsive-layout.md"

CASES_DATA = responsive_mod.load_fixture(CASES_PATH)
CONTROLS_DATA = responsive_mod.load_fixture(CONTROLS_PATH)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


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
        assert data["issue"] == 1179
        assert data["work_item"] == "UAD-E15-WP20-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP20-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    readme_text = README_PATH.read_text(encoding="utf-8").lower()
    assert "synthetic" in readme_text
    assert "cases.json" in readme_text
    assert "negative-controls.json" in readme_text

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc_text, "BREAKPOINT TABLE") == responsive_mod.render_breakpoint_table()
    assert _block(doc_text, "VIEW TABLE") == responsive_mod.render_view_table()

    covered_views = {case["view_id"] for case in CASES_DATA["layout_cases"]}
    assert covered_views == set(responsive_mod.VIEW_SPECS)


@pytest.mark.parametrize("case", CASES_DATA["viewport_cases"], ids=lambda c: c["id"])
def test_viewport_and_text_zoom_classification(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    result = responsive_mod.classify_breakpoint(
        case["width_px"],
        case["height_px"],
        case["text_zoom_pct"],
    )
    assert result["base_breakpoint"] == case["expected_base"]
    assert result["effective_breakpoint"] == case["expected_effective"]
    assert result["effective_css_width_px"] == case["expected_effective_css_width_px"]
    assert result["reflow_required"] is case["expected_reflow"]


@pytest.mark.parametrize("case", CASES_DATA["layout_cases"], ids=lambda c: c["id"])
def test_layout_cases_preserve_actions_information_and_collections(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    result = responsive_mod.evaluate_responsive_layout(
        case["view_id"],
        case["snapshot"],
        current_tenant_id=tenant_a if case["use_tenant"] else None,
        membership=membership if case["use_tenant"] else None,
        scopes=case["scopes"],
    )
    assert result["passed"] is case["expected_passed"], result["violations"]
    assert result["authorized"] is True
    assert result["plane"] == case["expected_plane"]
    assert result["collection"] == case["expected_collection"]
    assert result["viewport"]["effective_breakpoint"] == case["expected_effective_breakpoint"]
    assert result["viewport"]["reflow_required"] is case["expected_reflow"]
    assert list(result["violations"]) == case["expected_violations"]
    assert result["critical_actions_preserved"] == result["critical_actions_required"]
    assert result["information_fields_preserved"] == result["information_fields_required"]
    assert result["capabilities"] == responsive_mod.PASSIVE_CAPABILITIES

    if "expected_wide_mode" in case:
        assert result["wide_comparison"] is not None
        assert result["wide_comparison"]["passed"] is True
        assert result["wide_comparison"]["active_mode"] == case["expected_wide_mode"]


@pytest.mark.parametrize("case", CASES_DATA["long_label_cases"], ids=lambda c: c["id"])
def test_long_label_positive_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    result = responsive_mod.evaluate_long_label(case["spec"])
    assert result["passed"] is case["expected_passed"], result["violations"]
    assert list(result["violations"]) == case["expected_violations"]


@pytest.mark.parametrize("case", CASES_DATA["wide_comparison_cases"], ids=lambda c: c["id"])
def test_wide_comparison_accessible_alternatives(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    result = responsive_mod.evaluate_wide_comparison(
        case["view_id"],
        case["spec"],
        scopes=["catalog:read"],
    )
    assert result["passed"] is case["expected_passed"], result["violations"]
    assert result["narrow_or_zoomed"] is case["expected_narrow_or_zoomed"]
    assert list(result["violations"]) == case["expected_violations"]


@pytest.mark.parametrize("case", CASES_DATA["interaction_cases"], ids=lambda c: c["id"])
def test_touch_and_keyboard_interaction_parity(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}
    controls = CASES_DATA["interaction_controls"][case["controls_key"]]

    kwargs: dict[str, Any] = {
        "view_id": case["view_id"],
        "width_px": case["width_px"],
        "height_px": case["height_px"],
        "text_zoom_pct": case["text_zoom_pct"],
        "controls": controls,
        "scopes": case["scopes"],
    }
    if case["use_tenant"]:
        kwargs["current_tenant_id"] = tenant_a
        kwargs["membership"] = membership
    if "comparison_mode" in case:
        kwargs["comparison_mode"] = case["comparison_mode"]
    if "available_comparison_modes" in case:
        kwargs["available_comparison_modes"] = tuple(case["available_comparison_modes"])

    session = responsive_mod.ResponsiveInteractionSession(**kwargs)
    initial = session.snapshot()
    assert initial["active_control_id"] == "skip-to-main-content"
    assert initial["focus_trapped"] is False

    for step_idx, step in enumerate(case["steps"]):
        if step["op"] == "key":
            snap = session.press_key(step["value"])
        elif step["op"] == "touch":
            snap = session.touch_interact(step["gesture"], step["target_id"])
        else:
            pytest.fail(f"Unknown interaction op: {step['op']}")

        ctx = f"{case['id']} step {step_idx}"
        assert snap["active_control_id"] == step["expected_active"], ctx
        if "expected_drawer_open" in step:
            assert snap["drawer_open"] is step["expected_drawer_open"], ctx
        if "expected_overflow_open" in step:
            assert snap["overflow_menu_open"] is step["expected_overflow_open"], ctx
        if "expected_focus_trapped" in step:
            assert snap["focus_trapped"] is step["expected_focus_trapped"], ctx
        if "expected_last_action" in step:
            assert snap["last_action_activated"] == step["expected_last_action"], ctx
        if "expected_scroll_offset_px" in step:
            assert snap["scroll_offset_px"] == step["expected_scroll_offset_px"], ctx
        if "expected_column_index" in step:
            assert snap["active_column_index"] == step["expected_column_index"], ctx
        if "expected_comparison_mode" in step:
            assert snap["comparison_mode"] == step["expected_comparison_mode"], ctx


@pytest.mark.parametrize("case", CASES_DATA["tenant_switch_cases"], ids=lambda c: c["id"])
def test_tenant_switch_cache_purge(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    from_tenant = CASES_DATA["tenants"][case["from_tenant"]]
    to_tenant = CASES_DATA["tenants"][case["to_tenant"]]
    controls = CASES_DATA["interaction_controls"]["mobile_inventory_controls"]

    session = responsive_mod.ResponsiveInteractionSession(
        view_id=case["view_id"],
        width_px=case["width_px"],
        controls=controls,
        current_tenant_id=from_tenant,
        membership={"status": "active", "tenant_id": from_tenant},
        scopes=["tenant:read"],
    )
    assert session.snapshot()["cached_items_count"] == 1

    outcome = session.switch_tenant(
        to_tenant,
        membership={"status": case["to_membership_status"], "tenant_id": to_tenant},
        scopes=case["to_scopes"],
    )
    assert outcome["allowed"] is case["expected_allowed"]
    assert outcome["status"] == case["expected_status"]
    assert outcome["cached_items_cleared"] is case["expected_cached_items_cleared"]
    assert outcome["politeness"] == case["expected_politeness"]
    if "expected_code" in case:
        assert outcome["code"] == case["expected_code"]
    assert session.snapshot()["cached_items_count"] == case["expected_cached_items_count"]


@pytest.mark.parametrize("case", CASES_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_boundary_states_at_narrow_and_zoomed_widths(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    res = responsive_mod.evaluate_boundary_state(
        loading=case.get("loading", False),
        elapsed_ms=case.get("elapsed_ms", 0),
        http_status=case.get("http_status"),
        code=case.get("code"),
        item_count=case.get("item_count", 0),
        width_px=case["width_px"],
        text_zoom_pct=case["text_zoom_pct"],
    )
    assert res["boundary"] == case["expected_boundary"]
    assert res["aria_live"] == case["expected_aria_live"]
    assert res["aria_busy"] is case["expected_aria_busy"]
    assert res["retryable"] is case["expected_retryable"]
    assert res["recovery_action_accessible"] is True


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["viewport_error_controls"], ids=lambda c: c["id"])
def test_negative_control_invalid_viewports_and_zoom(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        responsive_mod.classify_breakpoint(
            ctrl["width_px"],
            ctrl["height_px"],
            ctrl["text_zoom_pct"],
        )
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["layout_violation_controls"], ids=lambda c: c["id"])
def test_negative_control_layout_violations(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}
    snapshot = copy.deepcopy(ctrl["snapshot"])

    if "mutate_shell_skip_link_first_focusable" in ctrl:
        broken_a11y = copy.deepcopy(shell_a11y.a11y_contract())
        broken_a11y["skip_link"]["first_focusable"] = ctrl["mutate_shell_skip_link_first_focusable"]
        snapshot["shell_a11y"] = broken_a11y

    res = responsive_mod.evaluate_responsive_layout(
        ctrl["view_id"],
        snapshot,
        current_tenant_id=tenant_a if ctrl["use_tenant"] else None,
        membership=membership if ctrl["use_tenant"] else None,
        scopes=ctrl["scopes"],
    )
    assert res["passed"] is ctrl["expected_passed"]
    assert list(res["violations"]) == ctrl["expected_violations"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["long_label_violation_controls"], ids=lambda c: c["id"])
def test_negative_control_long_label_violations(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    res = responsive_mod.evaluate_long_label(ctrl["spec"])
    assert res["passed"] is ctrl["expected_passed"]
    assert list(res["violations"]) == ctrl["expected_violations"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["long_label_error_controls"], ids=lambda c: c["id"])
def test_negative_control_long_label_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        responsive_mod.evaluate_long_label(ctrl["spec"])
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize(
    "ctrl", CONTROLS_DATA["wide_comparison_violation_controls"], ids=lambda c: c["id"]
)
def test_negative_control_wide_comparison_violations(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    res = responsive_mod.evaluate_wide_comparison(
        ctrl["view_id"],
        ctrl["spec"],
        scopes=["catalog:read"],
    )
    assert res["passed"] is ctrl["expected_passed"]
    assert list(res["violations"]) == ctrl["expected_violations"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["wide_comparison_error_controls"], ids=lambda c: c["id"])
def test_negative_control_wide_comparison_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        responsive_mod.evaluate_wide_comparison(
            ctrl["view_id"],
            ctrl["spec"],
            scopes=["catalog:read"],
            shared_record=ctrl.get("shared_record"),
        )
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["interaction_error_controls"], ids=lambda c: c["id"])
def test_negative_control_interaction_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    session = responsive_mod.ResponsiveInteractionSession(
        view_id="device-inventory",
        width_px=320,
        height_px=568,
        text_zoom_pct=200,
        controls=CONTROLS_DATA["interaction_controls"]["negative_controls"],
        current_tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
    )
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        if ctrl["op"] == "touch":
            session.touch_interact(ctrl["gesture"], ctrl["target_id"])
        elif ctrl["op"] == "key":
            session.press_key(ctrl["key"])
        else:
            pytest.fail(f"Unknown interaction control op: {ctrl['op']}")
    assert exc_info.value.code == ctrl["expected_error"]


def test_negative_control_session_structural_guards() -> None:
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    tenant_b = CONTROLS_DATA["tenants"]["tenant_b"]

    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_skip:
        responsive_mod.ResponsiveInteractionSession(
            view_id="device-inventory",
            width_px=320,
            controls=[{"id": "inspect-device-btn", "label": "Inspect device"}],
            current_tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes=["tenant:read"],
        )
    assert exc_skip.value.code == "skip_link_not_first"

    shared_session = responsive_mod.ResponsiveInteractionSession(
        view_id="hardware-compare",
        width_px=375,
        controls=CASES_DATA["interaction_controls"]["compare_controls"],
        scopes=["catalog:read"],
    )
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_shared:
        shared_session.switch_tenant(
            tenant_b,
            membership={"status": "active", "tenant_id": tenant_b},
            scopes=["tenant:read"],
        )
    assert exc_shared.value.code == "tenant_context_on_shared_catalog"


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["isolation_and_auth_controls"], ids=lambda c: c["id"])
def test_negative_control_three_collections_isolation_and_auth(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    tenant_a = CONTROLS_DATA["tenants"]["tenant_a"]
    tenant_b = CONTROLS_DATA["tenants"]["tenant_b"]
    op = ctrl["op"]

    if op == "authorize":
        decision = responsive_mod.authorize_view_access(
            ctrl["view_id"],
            current_tenant_id=tenant_a if ctrl["use_tenant"] else None,
            membership=(
                {"status": ctrl["membership_status"], "tenant_id": tenant_a}
                if ctrl["use_tenant"]
                else None
            ),
            scopes=ctrl["scopes"],
        )
        assert decision["allowed"] is ctrl["expected_allowed"]
        assert decision["code"] == ctrl["expected_code"]
        assert decision["http_status"] == ctrl["expected_http_status"]
    elif op == "authorize_error":
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.authorize_view_access(
                ctrl["view_id"],
                current_tenant_id=tenant_a if ctrl["use_tenant"] else None,
                membership=(
                    {"status": ctrl["membership_status"], "tenant_id": tenant_a}
                    if ctrl["use_tenant"]
                    else None
                ),
                scopes=ctrl["scopes"],
            )
        assert exc_info.value.code == ctrl["expected_error"]
    elif op == "cross_tenant_row":
        bad_snap = copy.deepcopy(CASES_DATA["layout_cases"][0]["snapshot"])
        bad_snap["rows"] = [{"tenant_id": tenant_b, "label": "Foreign Synthetic Node"}]
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.evaluate_responsive_layout(
                ctrl["view_id"],
                bad_snap,
                current_tenant_id=tenant_a,
                membership={"status": "active", "tenant_id": tenant_a},
                scopes=ctrl["scopes"],
            )
        assert exc_info.value.code == ctrl["expected_error"]
    elif op == "private_text":
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.assert_non_private_text(ctrl["text"])
        assert exc_info.value.code == ctrl["expected_error"]
    else:
        pytest.fail(f"Unknown isolation control op: {op}")


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["boundary_error_controls"], ids=lambda c: c["id"])
def test_negative_control_boundary_errors(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
        responsive_mod.evaluate_boundary_state(
            http_status=ctrl["http_status"],
            code=ctrl["code"],
        )
    assert exc_info.value.code == ctrl["expected_error"]


@pytest.mark.parametrize("ctrl", CONTROLS_DATA["fixture_loader_controls"], ids=lambda c: c["id"])
def test_negative_control_fixture_loader_requires_synthetic_true(ctrl: dict[str, Any]) -> None:
    assert ctrl["synthetic"] is True
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as tmp:
        json.dump(ctrl["payload"], tmp)
        tmp.flush()
        with pytest.raises(responsive_mod.ResponsiveLayoutError) as exc_info:
            responsive_mod.load_fixture(Path(tmp.name))
    assert exc_info.value.code == ctrl["expected_error"]
