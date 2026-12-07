"""Offline tests for keyboard, semantics, and manual assistive-device acceptance (E15-19, #1152).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement:
- Key task paths navigable with visible focus and clear status across both
  planes (user_data, hardware_catalog, software_catalog);
- Automated Axe fixtures cannot substitute for manual assistive-device evidence;
- Focused row changes (ArrowDown/Up/Home/End/PageDown/PageUp/Enter/Space/Escape/Tab),
  row-mutation focus retention/recovery, and tenant-switch state purge;
- Screen-reader announcements: polite vs assertive live regions, aria-busy,
  non-color-only status, explicit unverified/conflicting/unknown provenance,
  passive-only markers, and fail-closed rejection of private IDs/values;
- Manual assistive-device checklist completeness, profile requirements, and
  sanitized observation notes;
- Fail-closed tenant isolation, shared-catalog unit rejection, boundary states,
  and contract doc table/fixture synchronization.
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

MODULE_NAME = "e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


a11y_verif = _load_module(MODULE_NAME, MODULE_PATH)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-19-a11y-verification.md"


def _fixture() -> dict:
    return a11y_verif.load_fixture(FIXTURE_PATH)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _shell_with_mutations(mutations: list[str]) -> dict:
    contract = copy.deepcopy(shell_a11y.a11y_contract())
    for op in mutations:
        if op == "remove_main":
            contract["landmarks"] = [
                lm for lm in contract["landmarks"] if lm.get("role") != "main"
            ]
        elif op == "skip_not_first":
            contract["skip_link"]["first_focusable"] = False
        else:
            raise AssertionError(f"unknown mutation {op!r}")
    return contract


def test_task_path_access_and_three_collections_boundaries() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]

    for case in fixture["task_path_cases"]:
        tenant = tenant_a if case["use_tenant"] else None
        if "expected_error" in case:
            with pytest.raises(a11y_verif.A11yVerificationError) as exc_info:
                a11y_verif.evaluate_task_path_access(
                    case["task_id"],
                    current_tenant_id=tenant,
                    membership=case["membership"],
                    scopes=case["scopes"],
                )
            assert exc_info.value.code == case["expected_error"], case["id"]
            continue

        result = a11y_verif.evaluate_task_path_access(
            case["task_id"],
            current_tenant_id=tenant,
            membership=case["membership"],
            scopes=case["scopes"],
        )
        assert result["allowed"] is case["expected_allowed"], case["id"]
        if case["expected_allowed"]:
            assert result["plane"] == case["expected_plane"], case["id"]
            assert result["collection"] == case["expected_collection"], case["id"]
        else:
            assert result["code"] == case["expected_code"], case["id"]

    # Shared catalog rejects unit-specific fields fail-closed.
    with pytest.raises(a11y_verif.A11yVerificationError) as exc_info:
        a11y_verif.evaluate_task_path_access(
            "hardware-catalog-compare",
            scopes=["catalog:read"],
            shared_record=fixture["datasets"]["unit_polluted_catalog_row"],
        )
    assert exc_info.value.code == "unit_record_in_shared_catalog"


def test_focused_row_navigation_from_fixtures() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    for case in fixture["focused_row_cases"]:
        task_id = case["task_id"]
        spec = a11y_verif.get_task_path_spec(task_id)
        is_private = spec.plane.value == "private_user_device"
        rows = (
            fixture["datasets"]["inventory_rows"]
            if is_private
            else fixture["datasets"]["hardware_catalog_rows"]
        )
        nav = a11y_verif.FocusedRowNavigator(
            task_id=task_id,
            rows=rows,
            tenant_id=tenant_a if is_private else None,
            membership=membership if is_private else None,
            scopes=["tenant:read"] if is_private else ["catalog:read"],
        )
        snap = nav.snapshot()
        for key in case["keys"]:
            snap = nav.press_key(key)

        assert snap["active_row_key"] == case["expected_active_row_key"], case["id"]
        if "expected_selected_row_key" in case:
            assert snap["selected_row_key"] == case["expected_selected_row_key"], case["id"]
        if "expected_focus_target" in case:
            assert snap["focus_target"] == case["expected_focus_target"], case["id"]
        if "expected_focus_trapped" in case:
            assert snap["focus_trapped"] is case["expected_focus_trapped"], case["id"]
        if "expected_announcement_contains" in case:
            msg = snap["announcement"]["message"]
            for snippet in case["expected_announcement_contains"]:
                assert snippet in msg, (case["id"], snippet, msg)
        if "expected_politeness" in case:
            assert snap["announcement"]["aria_live"] == case["expected_politeness"], case["id"]

        assert snap["focus_issues"] == [], case["id"]
        ann_check = a11y_verif.validate_announcement(snap["announcement"])
        assert ann_check["valid"] is True, (case["id"], ann_check)


def test_focused_row_mutations_roving_tabindex_and_tenant_purge() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    tenant_b = fixture["tenants"]["tenant_b"]
    rows = fixture["datasets"]["inventory_rows"]

    nav = a11y_verif.FocusedRowNavigator(
        task_id="inventory-devices-table",
        rows=rows,
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
        page_jump=2,
    )
    # Move focus to Laptop Bravo (index 1) and verify roving tabindex.
    snap = nav.press_key("ArrowDown")
    assert snap["roving_tabindex"] == {
        "row-example-alpha": -1,
        "row-example-bravo": 0,
        "row-example-charlie": -1,
    }

    # Reorder / sort rows: focus must stay on row-example-bravo even at new index 0.
    reordered = [rows[1], rows[2], rows[0]]
    snap = nav.apply_row_mutation(reordered, reason="sort")
    assert snap["active_row_key"] == "row-example-bravo"
    assert snap["active_index"] == 0
    assert "Focus preserved after sort" in snap["announcement"]["message"]

    # Remove currently focused row: focus recovers deterministically to surviving row.
    snap = nav.apply_row_mutation([rows[2], rows[0]], reason="filter")
    assert snap["active_row_key"] == "row-example-charlie"
    assert "Focused row removed after filter" in snap["announcement"]["message"]

    # PageDown / End / PageUp / Shift+Tab navigation.
    snap = nav.press_key("End")
    assert snap["active_row_key"] == "row-example-alpha"
    snap = nav.press_key("PageUp")
    assert snap["active_row_key"] == "row-example-charlie"
    snap = nav.press_key("Shift+Tab")
    assert snap["focus_target"] == "previous-landmark"
    assert snap["focus_trapped"] is False

    # Empty row update moves focus cleanly to main-content.
    snap = nav.apply_row_mutation([], reason="filter")
    assert snap["row_count"] == 0
    assert snap["focus_target"] == "main-content"
    assert snap["announcement"]["status"] == "empty"

    # Cross-tenant row injection fails closed.
    with pytest.raises(a11y_verif.A11yVerificationError) as exc_info:
        a11y_verif.FocusedRowNavigator(
            task_id="inventory-devices-table",
            rows=[fixture["datasets"]["foreign_tenant_row"]],
            tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes=["tenant:read"],
        )
    assert exc_info.value.code == "cross_tenant_record"

    # Tenant swap to unauthorized tenant purges rows and sets assertive denial alert.
    snap = nav.swap_tenant(
        tenant_b,
        membership={"status": "revoked", "tenant_id": tenant_b},
        rows=rows,
    )
    assert snap["row_count"] == 0
    assert snap["active_row_key"] is None
    assert snap["focus_target"] == "alert-region"
    assert snap["announcement"]["status"] == "denied"
    assert snap["announcement"]["aria_live"] == "assertive"

    # Unsupported key fails closed.
    with pytest.raises(a11y_verif.A11yVerificationError) as exc_info:
        nav.press_key("F12")
    assert exc_info.value.code == "unsupported_key"


def test_screen_reader_announcement_privacy_and_semantics_guards() -> None:
    # Private UUID, opaque handle, email, or serial token in announcement must fail closed.
    for bad_text in (
        "Row 1: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "Row 1: dev_0123456789abcdef",
        "Row 1: user@example.com",
        "Row 1: serial:EXAMPLE-1234",
    ):
        with pytest.raises(a11y_verif.A11yVerificationError):
            a11y_verif.assert_non_private_text(bad_text, where="announcement")

    # Wrong live-region politeness / missing aria_atomic / color-only fails validation.
    bad_ann = {
        "status": "denied",
        "role": "status",
        "aria_live": "polite",
        "aria_atomic": False,
        "aria_busy": True,
        "non_color_only": False,
        "message": "Access denied.",
    }
    res = a11y_verif.validate_announcement(bad_ann)
    assert res["valid"] is False
    assert set(res["issues"]) == {
        "aria_atomic_required",
        "aria_busy_mismatch",
        "assertive_alert_required",
        "color_only_status",
    }

    # Visible focus indicator rejects invisible, low-contrast, obscured, small target, and trapped focus.
    bad_focus = a11y_verif.FocusIndicator(
        element_id="row-0",
        visible=False,
        outline_px=1,
        contrast_ratio=2.1,
        obscured=True,
        target_size_px=24,
        focus_trapped=True,
        non_color_only=False,
    )
    assert a11y_verif.validate_focus_indicator(bad_focus) == (
        "color_only",
        "focus_contrast",
        "focus_invisible",
        "focus_obscured",
        "focus_trapped",
        "target_size",
    )


def test_axe_fixtures_evaluation() -> None:
    fixture = _fixture()
    for case in fixture["axe_cases"]:
        axe_input = copy.deepcopy(case["fixture"])
        mutations = case.get("mutate_shell") or []
        axe_input["a11y_contract"] = _shell_with_mutations(mutations)

        report = a11y_verif.evaluate_axe_fixture(axe_input)
        assert report["automated_status"] == case["expected_status"], case["id"]
        assert report["can_substitute_for_device_evidence"] is False, case["id"]
        violation_codes = sorted(v["code"] for v in report["violations"])
        assert violation_codes == sorted(case["expected_violations"]), case["id"]


def test_manual_checklist_and_automated_non_substitution_invariant() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    membership = {"status": "active", "tenant_id": tenant_a}

    passing_axe = copy.deepcopy(fixture["axe_cases"][0]["fixture"])
    passing_axe["a11y_contract"] = shell_a11y.a11y_contract()

    for case in fixture["manual_checklist_cases"]:
        res = a11y_verif.evaluate_manual_checklist(case["evidence"])
        assert res["status"] == case["expected_status"], case["id"]
        assert res["acceptance_met"] is case["expected_acceptance_met"], case["id"]
        if "expected_failed_checks" in case:
            assert res["failed_checks"] == sorted(case["expected_failed_checks"]), case["id"]
        if "expected_unexercised_checks" in case:
            assert res["unexercised_checks"] == sorted(case["expected_unexercised_checks"]), case["id"]

    # Automated Axe pass + passing manual evidence => accepted.
    accepted = a11y_verif.verify_accessibility_acceptance(
        task_id="inventory-devices-table",
        axe_fixture=passing_axe,
        manual_evidence=fixture["manual_checklist_cases"][0]["evidence"],
        current_tenant_id=tenant_a,
        membership=membership,
        scopes=["tenant:read"],
    )
    assert accepted["acceptance_ready"] is True
    assert accepted["acceptance_status"] == "accepted"
    assert accepted["can_substitute_for_device_evidence"] is False
    assert accepted["capabilities"] == a11y_verif.PASSIVE_CAPABILITIES

    # Automated Axe pass WITHOUT manual evidence => NEVER accepted.
    missing_manual = a11y_verif.verify_accessibility_acceptance(
        task_id="inventory-devices-table",
        axe_fixture=passing_axe,
        manual_evidence=None,
        current_tenant_id=tenant_a,
        membership=membership,
        scopes=["tenant:read"],
    )
    assert missing_manual["acceptance_ready"] is False
    assert missing_manual["acceptance_status"] == "incomplete_device_evidence"
    assert missing_manual["blocking_reason"] == "manual_assistive_device_evidence_required"

    # Attempting to substitute automated Axe results for device evidence fails closed.
    with pytest.raises(a11y_verif.A11yVerificationError) as exc_info:
        a11y_verif.verify_accessibility_acceptance(
            task_id="inventory-devices-table",
            axe_fixture=passing_axe,
            manual_evidence=None,
            substitute_automated_for_manual=True,
            current_tenant_id=tenant_a,
            membership=membership,
            scopes=["tenant:read"],
        )
    assert exc_info.value.code == "automated_cannot_substitute_for_device_evidence"

    # Keyboard-only profile without any screen-reader profile is rejected fail-closed.
    kb_only = copy.deepcopy(fixture["manual_checklist_cases"][0]["evidence"])
    kb_only["device_profiles"] = ["keyboard_only_desktop"]
    with pytest.raises(a11y_verif.A11yVerificationError) as exc_info:
        a11y_verif.evaluate_manual_checklist(kb_only)
    assert exc_info.value.code == "missing_screen_reader_profile"

    # Private serial/key inside manual evidence notes is rejected fail-closed.
    leaked_notes = copy.deepcopy(fixture["manual_checklist_cases"][0]["evidence"])
    leaked_notes["checks"]["CHK-SR-01"]["notes"] = "Spoke serial_number=EXAMPLE-123456"
    with pytest.raises(a11y_verif.A11yVerificationError):
        a11y_verif.evaluate_manual_checklist(leaked_notes)


def test_boundary_views_and_passive_only_contract() -> None:
    fixture = _fixture()
    tenant_a = fixture["tenants"]["tenant_a"]
    passing_axe = copy.deepcopy(fixture["axe_cases"][0]["fixture"])
    passing_axe["a11y_contract"] = shell_a11y.a11y_contract()
    passing_manual = fixture["manual_checklist_cases"][0]["evidence"]

    for case in fixture["boundary_cases"]:
        view = a11y_verif.build_verification_view(
            task_id=case["task_id"],
            axe_fixture=passing_axe,
            manual_evidence=None if case.get("omit_manual") else passing_manual,
            current_tenant_id=tenant_a,
            membership=case["membership"],
            scopes=case["scopes"],
            loading=case["loading"],
            elapsed_ms=case["elapsed_ms"],
            http_status=case["http_status"],
            error_code=case.get("error_code"),
        )
        assert view["boundary"]["status"] == case["expected_boundary"], case["id"]
        assert view["boundary"]["announcement"]["aria_live"] == case["expected_politeness"], case["id"]
        assert view["boundary"]["aria_busy"] is case["expected_aria_busy"], case["id"]
        assert view["boundary"]["focus"] == case["expected_focus"], case["id"]
        assert shell_a11y.validate_a11y_contract(view["a11y"]) == (), case["id"]
        assert view["capabilities"] == a11y_verif.PASSIVE_CAPABILITIES, case["id"]
        ann_check = a11y_verif.validate_announcement(view["boundary"]["announcement"])
        assert ann_check["valid"] is True, (case["id"], ann_check)

    # Ambiguous HTTP status / error_code fails closed.
    with pytest.raises(a11y_verif.A11yVerificationError) as exc_info:
        a11y_verif.build_verification_view(
            task_id="inventory-devices-table",
            axe_fixture=passing_axe,
            manual_evidence=passing_manual,
            current_tenant_id=tenant_a,
            membership={"status": "active", "tenant_id": tenant_a},
            scopes=["tenant:read"],
            http_status=403,
            error_code="UAD_AUTH_UNAUTHENTICATED",
        )
    assert exc_info.value.code == "ambiguous_error_mapping"


def test_contract_doc_tables_and_fixture_cases_in_sync() -> None:
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "TASK_PATH TABLE") == a11y_verif.render_task_path_table()
    assert _block(text, "CHECKLIST TABLE") == a11y_verif.render_checklist_table()
    assert _block(text, "BOUNDARY TABLE") == a11y_verif.render_boundary_table()

    fixture = _fixture()
    for group in (
        "task_path_cases",
        "focused_row_cases",
        "axe_cases",
        "manual_checklist_cases",
        "boundary_cases",
    ):
        for case in fixture[group]:
            assert case["id"] in text, (group, case["id"])
