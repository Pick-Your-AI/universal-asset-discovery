"""Offline contract tests for UAD-E15-WP19-T01-ST01 (#1177).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e15/a11y/verification/`` against the parent T01 module
(``apps/dashboard/a11y/verification/e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model.py``),
covering:
  - Key task paths across all three collections (user_data, hardware_catalog, software_catalog)
  - Focused row keyboard traversal, roving tabindex, mutation recovery, and tenant swap purge
  - Screen-reader live-region announcements (polite status-region vs assertive alert-region)
    and fail-closed rejection of private identifiers/tokens
  - Offline Axe structural & WCAG 2.2 AA focus/contrast/target-size checks
  - Manual assistive-device checklist validation and the non-substitution invariant
  - Boundary state transitions and fail-closed negative controls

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

A11Y_MODULE_NAME = "e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model"
A11Y_MODULE_PATH = (
    ROOT
    / "apps"
    / "dashboard"
    / "a11y"
    / "verification"
    / f"{A11Y_MODULE_NAME}.py"
)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


a11y_mod = _load_module(A11Y_MODULE_NAME, A11Y_MODULE_PATH)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from services.api.architecture.contracts import Plane  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "a11y" / "verification"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
PARENT_FIXTURE_PATH = ROOT / "apps" / "dashboard" / "a11y" / "verification" / "fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-19-a11y-verification.md"

CASES_DATA = a11y_mod.load_fixture(CASES_PATH)
CONTROLS_DATA = a11y_mod.load_fixture(CONTROLS_PATH)
TENANTS = CASES_DATA["tenants"]
DATASETS = CASES_DATA["datasets"]
CONTROLS = CONTROLS_DATA["controls"]

AXE_CASES_BY_ID = {case["id"]: case for case in CASES_DATA["axe_cases"]}
MANUAL_CASES_BY_ID = {case["id"]: case for case in CASES_DATA["manual_checklist_cases"]}


def _control(control_id: str) -> dict[str, Any]:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def _shell_with_mutations(mutations: list[str]) -> dict[str, Any]:
    contract = copy.deepcopy(shell_a11y.a11y_contract())
    for op in mutations:
        if op == "remove_main":
            contract["landmarks"] = [
                lm for lm in contract["landmarks"] if lm.get("role") != "main"
            ]
        elif op == "skip_not_first":
            contract["skip_link"]["first_focusable"] = False
        else:
            raise AssertionError(f"Unknown shell mutation: {op!r}")
    return contract


def _build_axe_input(fixture_body: dict[str, Any], mutations: list[str] | None = None) -> dict[str, Any]:
    axe_input = copy.deepcopy(fixture_body)
    axe_input["a11y_contract"] = _shell_with_mutations(mutations or [])
    return axe_input


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_layout_synthetic_labeling_and_doc_sync() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 1177
        assert data["work_item"] == "UAD-E15-WP19-T01-ST01"
        assert data["parent_work_item"] == "UAD-E15-WP19-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    readme_text = README_PATH.read_text(encoding="utf-8").lower()
    assert "synthetic" in readme_text
    assert "cases.json" in readme_text
    assert "negative-controls.json" in readme_text

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc_text, "TASK_PATH TABLE") == a11y_mod.render_task_path_table()
    assert _block(doc_text, "CHECKLIST TABLE") == a11y_mod.render_checklist_table()
    assert _block(doc_text, "BOUNDARY TABLE") == a11y_mod.render_boundary_table()

    # Every defined task path must be covered in task_path_cases.
    covered_tasks = {case["task_id"] for case in CASES_DATA["task_path_cases"]}
    assert covered_tasks == set(a11y_mod.TASK_PATH_SPECS)


@pytest.mark.parametrize("case", CASES_DATA["task_path_cases"], ids=lambda c: c["id"])
def test_task_path_cases_enforce_three_collections_and_roles(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = case["expected"]
    spec = a11y_mod.get_task_path_spec(case["task_id"])
    assert spec.plane.value == expected["plane"]
    assert spec.collection == expected["collection"]
    assert spec.primary_role == expected["primary_role"]
    assert spec.required_scope == expected["required_scope"]
    assert spec.row_navigation_required is expected["row_navigation_required"]

    tenant = TENANTS["tenant_a"] if case["use_tenant"] else None
    result = a11y_mod.evaluate_task_path_access(
        case["task_id"],
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
    )
    assert result["allowed"] is expected["allowed"]
    assert result["status"] == expected["status"]
    assert result["http_status"] == expected["http_status"]
    assert result["plane"] == expected["plane"]
    assert result["collection"] == expected["collection"]


@pytest.mark.parametrize("case", CASES_DATA["focused_row_cases"], ids=lambda c: c["id"])
def test_focused_row_navigation_keyboard_roving_tabindex_and_announcements(
    case: dict[str, Any],
) -> None:
    assert case["synthetic"] is True
    spec = a11y_mod.get_task_path_spec(case["task_id"])
    is_private = spec.plane is Plane.PRIVATE_USER_DEVICE
    tenant_a = TENANTS["tenant_a"]
    rows = case["rows_override"] if "rows_override" in case else DATASETS[case["dataset"]]

    nav = a11y_mod.FocusedRowNavigator(
        task_id=case["task_id"],
        rows=rows,
        tenant_id=tenant_a if is_private else None,
        membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
        scopes=["tenant:read"] if is_private else ["catalog:read"],
        page_jump=case["page_jump"],
    )
    snap = nav.snapshot()
    for key in case["keys"]:
        snap = nav.press_key(key)

    expected = case["expected"]
    assert snap["active_index"] == expected["active_index"]
    assert snap["active_row_key"] == expected["active_row_key"]
    assert snap["selected_row_key"] == expected["selected_row_key"]
    assert snap["focus_target"] == expected["focus_target"]
    assert snap["focus_trapped"] is expected["focus_trapped"]
    assert snap["focus_issues"] == []
    if "aria_activedescendant" in expected:
        assert snap["aria_activedescendant"] == expected["aria_activedescendant"]
    if "roving_tabindex" in expected:
        assert snap["roving_tabindex"] == expected["roving_tabindex"]

    ann = snap["announcement"]
    assert ann["status"] == expected["announcement_status"]
    assert ann["aria_live"] == expected["politeness"]
    for snippet in expected["announcement_contains"]:
        assert snippet in ann["message"]
    ann_check = a11y_mod.validate_announcement(ann)
    assert ann_check == {"valid": True, "issues": ()}


@pytest.mark.parametrize(
    "case", CASES_DATA["row_mutation_and_tenant_swap_cases"], ids=lambda c: c["id"]
)
def test_row_mutation_focus_recovery_and_tenant_swap_purge(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    tenant_a = TENANTS["tenant_a"]
    rows = DATASETS[case["initial_dataset"]]
    rows_by_key = {row["row_key"]: row for row in rows}

    nav = a11y_mod.FocusedRowNavigator(
        task_id=case["task_id"],
        rows=rows,
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
    )
    for key in case["initial_keys"]:
        nav.press_key(key)

    if case["operation"] == "mutation":
        new_rows = [rows_by_key[key] for key in case["new_row_order"]]
        snap = nav.apply_row_mutation(new_rows, reason=case["mutation_reason"])
    elif case["operation"] == "swap_tenant":
        snap = nav.swap_tenant(
            TENANTS[case["target_tenant"]],
            membership=case["target_membership"],
            scopes=case["target_scopes"],
            rows=DATASETS[case["target_dataset"]],
        )
    else:
        raise AssertionError(f"Unsupported operation: {case['operation']!r}")

    expected = case["expected"]
    assert snap["active_index"] == expected["active_index"]
    assert snap["active_row_key"] == expected["active_row_key"]
    assert snap["focus_target"] == expected["focus_target"]
    if "row_count" in expected:
        assert snap["row_count"] == expected["row_count"]
    if "selected_row_key" in expected:
        assert snap["selected_row_key"] == expected["selected_row_key"]

    ann = snap["announcement"]
    assert ann["status"] == expected["announcement_status"]
    assert ann["aria_live"] == expected["politeness"]
    for snippet in expected["announcement_contains"]:
        assert snippet in ann["message"]
    assert a11y_mod.validate_announcement(ann)["valid"] is True


@pytest.mark.parametrize("case", CASES_DATA["axe_cases"], ids=lambda c: c["id"])
def test_axe_passing_fixtures_cover_all_roles_and_never_substitute(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = case["expected"]
    axe_input = _build_axe_input(case["fixture"])
    report = a11y_mod.evaluate_axe_fixture(axe_input)

    assert report["standard"] == "wcag22aa"
    assert report["automated_status"] == expected["automated_status"]
    assert report["violation_count"] == expected["violation_count"]
    assert report["violations"] == expected["violations"]
    assert report["can_substitute_for_device_evidence"] is expected["can_substitute_for_device_evidence"]
    assert report["plane"] == expected["plane"]
    assert report["collection"] == expected["collection"]
    for passed_rule in expected["required_passes"]:
        assert passed_rule in report["passes"]


@pytest.mark.parametrize("case", CASES_DATA["manual_checklist_cases"], ids=lambda c: c["id"])
def test_manual_checklist_passing_profiles_cover_all_required_checks(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = case["expected"]
    res = a11y_mod.evaluate_manual_checklist(case["evidence"])

    assert res["present"] is expected["present"]
    assert res["status"] == expected["status"]
    assert res["completed_required"] == expected["completed_required"]
    assert res["total_required"] == expected["total_required"]
    assert res["missing_checks"] == expected["missing_checks"]
    assert res["failed_checks"] == expected["failed_checks"]
    assert res["unexercised_checks"] == expected["unexercised_checks"]
    assert res["acceptance_met"] is expected["acceptance_met"]
    assert res["device_profiles"] == case["evidence"]["device_profiles"]


@pytest.mark.parametrize("case", CASES_DATA["acceptance_cases"], ids=lambda c: c["id"])
def test_acceptance_and_verification_view_when_axe_and_manual_pass(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = case["expected"]
    tenant = TENANTS["tenant_a"] if case["use_tenant"] else None
    axe_input = _build_axe_input(AXE_CASES_BY_ID[case["axe_case_id"]]["fixture"])
    manual_evidence = MANUAL_CASES_BY_ID[case["manual_case_id"]]["evidence"]

    report = a11y_mod.verify_accessibility_acceptance(
        task_id=case["task_id"],
        axe_fixture=axe_input,
        manual_evidence=manual_evidence,
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
    )
    assert report["acceptance_ready"] is expected["acceptance_ready"]
    assert report["acceptance_status"] == expected["acceptance_status"]
    assert report["blocking_reason"] is expected["blocking_reason"]
    assert report["can_substitute_for_device_evidence"] is expected["can_substitute_for_device_evidence"]
    assert report["capabilities"] == a11y_mod.PASSIVE_CAPABILITIES

    view = a11y_mod.build_verification_view(
        task_id=case["task_id"],
        axe_fixture=axe_input,
        manual_evidence=manual_evidence,
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
    )
    assert view["page_title"] == a11y_mod.PAGE_TITLE
    assert view["heading_id"] == a11y_mod.PAGE_HEADING_ID
    assert view["boundary"]["status"] == expected["boundary_status"]
    assert view["boundary"]["announcement"]["aria_live"] == expected["boundary_politeness"]
    assert view["boundary"]["aria_busy"] is expected["boundary_aria_busy"]
    assert view["boundary"]["focus"] == expected["boundary_focus"]
    assert shell_a11y.validate_a11y_contract(view["a11y"]) == ()
    assert view["capabilities"] == a11y_mod.PASSIVE_CAPABILITIES


@pytest.mark.parametrize("case", CASES_DATA["announcement_cases"], ids=lambda c: c["id"])
def test_announcement_cases_validate_live_region_politeness(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    res = a11y_mod.validate_announcement(case["announcement"])
    assert res["valid"] is case["expected_valid"]
    assert res["issues"] == ()


@pytest.mark.parametrize("case", CASES_DATA["boundary_cases"], ids=lambda c: c["id"])
def test_boundary_cases_cover_loading_slow_ready_empty_denied_and_error(
    case: dict[str, Any],
) -> None:
    assert case["synthetic"] is True
    expected = case["expected"]
    tenant = TENANTS["tenant_a"] if case.get("use_tenant", True) else None
    axe_input = _build_axe_input(AXE_CASES_BY_ID["axe-pass-inventory-table"]["fixture"])
    manual_evidence = (
        None
        if case.get("omit_manual")
        else MANUAL_CASES_BY_ID["manual-pass-nvda-and-voiceover-macos"]["evidence"]
    )

    view = a11y_mod.build_verification_view(
        task_id=case["task_id"],
        axe_fixture=axe_input,
        manual_evidence=manual_evidence,
        current_tenant_id=tenant,
        membership=case["membership"],
        scopes=case["scopes"],
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case.get("error_code"),
    )
    boundary = view["boundary"]
    assert boundary["status"] == expected["status"]
    assert boundary["announcement"]["aria_live"] == expected["politeness"]
    assert boundary["announcement"]["role"] == expected["role"]
    assert boundary["aria_busy"] is expected["aria_busy"]
    assert boundary["focus"] == expected["focus"]
    assert boundary["code"] == expected["code"]
    if "message" in expected:
        assert boundary["announcement"]["message"] == expected["message"]
    assert a11y_mod.validate_announcement(boundary["announcement"])["valid"] is True
    assert view["capabilities"] == a11y_mod.PASSIVE_CAPABILITIES


# ------------------------------------------------------------------ Negative Controls


def test_negative_control_task_path_access_and_three_collections() -> None:
    ctrl = _control("NC-A11Y-001-TASK-PATH-AND-THREE-COLLECTIONS")
    assert ctrl["synthetic"] is True
    tenant_a = TENANTS["tenant_a"]

    for case in ctrl["access_cases"]:
        if "expected_exception" in case:
            with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
                a11y_mod.evaluate_task_path_access(
                    case["task_id"],
                    current_tenant_id=case["tenant_id"],
                    membership=case["membership"],
                    scopes=case["scopes"],
                    shared_record=case.get("shared_record"),
                )
            assert exc_info.value.code == case["expected_code"], case["case_id"]
        else:
            res = a11y_mod.evaluate_task_path_access(
                case["task_id"],
                current_tenant_id=case["tenant_id"],
                membership=case["membership"],
                scopes=case["scopes"],
                shared_record=case.get("shared_record"),
            )
            assert res["allowed"] is case["expected_allowed"], case["case_id"]
            assert res["code"] == case["expected_code"], case["case_id"]
            assert res["http_status"] == case["expected_http_status"], case["case_id"]
            assert res["error_code"] == case["expected_error_code"], case["case_id"]

    for case in ctrl["navigator_error_cases"]:
        is_private = case["use_tenant"]
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.FocusedRowNavigator(
                task_id=case["task_id"],
                rows=case["rows"],
                tenant_id=tenant_a if is_private else None,
                membership={"status": "active", "tenant_id": tenant_a} if is_private else None,
                scopes=["tenant:read"] if is_private else ["catalog:read"],
            )
        assert exc_info.value.code == case["expected_code"], case["case_id"]

    # Shared catalog navigator forbids swap_tenant fail-closed.
    shared_nav = a11y_mod.FocusedRowNavigator(
        task_id="hardware-catalog-compare",
        rows=DATASETS["hardware_catalog_rows"],
        scopes=["catalog:read"],
    )
    with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
        shared_nav.swap_tenant(tenant_a)
    assert exc_info.value.code == "tenant_context_on_shared_catalog"

    # Unsupported keys fail closed.
    private_nav = a11y_mod.FocusedRowNavigator(
        task_id="inventory-devices-table",
        rows=DATASETS["inventory_rows"],
        tenant_id=tenant_a,
        membership={"status": "active", "tenant_id": tenant_a},
        scopes=["tenant:read"],
    )
    for bad_key in ctrl["unsupported_keys"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            private_nav.press_key(bad_key)
        assert exc_info.value.code == "unsupported_key", bad_key


def test_negative_control_axe_structural_and_focus_violations() -> None:
    ctrl = _control("NC-A11Y-002-AXE-AND-FOCUS-VIOLATIONS")
    assert ctrl["synthetic"] is True

    for case in ctrl["axe_failure_cases"]:
        if case.get("omit_shell_contract"):
            axe_input = copy.deepcopy(case["fixture"])
        else:
            axe_input = _build_axe_input(case["fixture"], case.get("mutate_shell"))
        report = a11y_mod.evaluate_axe_fixture(axe_input)
        assert report["automated_status"] == "failed", case["case_id"]
        assert report["can_substitute_for_device_evidence"] is False, case["case_id"]
        codes = sorted(v["code"] for v in report["violations"])
        assert codes == sorted(case["expected_violations"]), case["case_id"]

    for case in ctrl["axe_exception_cases"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.evaluate_axe_fixture(case["fixture"])
        assert exc_info.value.code == case["expected_code"], case["case_id"]


def test_negative_control_announcement_and_privacy_guards() -> None:
    ctrl = _control("NC-A11Y-003-ANNOUNCEMENT-AND-PRIVACY-GUARDS")
    assert ctrl["synthetic"] is True

    for case in ctrl["invalid_announcements"]:
        res = a11y_mod.validate_announcement(case["announcement"])
        assert res["valid"] is False, case["case_id"]
        assert list(res["issues"]) == sorted(case["expected_issues"]), case["case_id"]

    for sample in ctrl["private_text_samples"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.assert_non_private_text(sample["text"], where="announcement")
        assert exc_info.value.code == sample["expected_code"], sample["case_id"]

        with pytest.raises(a11y_mod.A11yVerificationError) as row_exc:
            a11y_mod.format_row_announcement(
                {"label": sample["text"], "status": "online", "provenance": "verified"},
                position=1,
                total=1,
            )
        assert row_exc.value.code == sample["expected_code"], sample["case_id"]

    with pytest.raises(a11y_mod.A11yVerificationError) as empty_exc:
        a11y_mod.format_row_announcement(
            {"label": "   ", "status": "online", "provenance": "verified"},
            position=1,
            total=1,
        )
    assert empty_exc.value.code == "missing_row_label"

    for item in ctrl["private_key_payloads"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            if item["target"] == "axe":
                a11y_mod.evaluate_axe_fixture(item["payload"])
            else:
                a11y_mod.evaluate_manual_checklist(item["payload"])
        assert exc_info.value.code == item["expected_code"], item["case_id"]


def test_negative_control_manual_evidence_and_non_substitution() -> None:
    ctrl = _control("NC-A11Y-004-MANUAL-EVIDENCE-AND-NON-SUBSTITUTION")
    assert ctrl["synthetic"] is True
    tenant_a = TENANTS["tenant_a"]
    axe_failures_by_id = {
        c["case_id"]: c
        for c in _control("NC-A11Y-002-AXE-AND-FOCUS-VIOLATIONS")["axe_failure_cases"]
    }

    for case in ctrl["non_substitution_cases"]:
        if "axe_case_id" in case:
            axe_input = _build_axe_input(AXE_CASES_BY_ID[case["axe_case_id"]]["fixture"])
        else:
            fail_case = axe_failures_by_id[case["axe_control_case_id"]]
            axe_input = _build_axe_input(fail_case["fixture"], fail_case.get("mutate_shell"))

        if "manual_case_id" in case:
            manual_evidence = MANUAL_CASES_BY_ID[case["manual_case_id"]]["evidence"]
        else:
            manual_evidence = case.get("manual_evidence")

        tenant = tenant_a if case["use_tenant"] else None
        if "expected_exception" in case:
            with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
                a11y_mod.verify_accessibility_acceptance(
                    task_id=case["task_id"],
                    axe_fixture=axe_input,
                    manual_evidence=manual_evidence,
                    substitute_automated_for_manual=case["substitute_automated_for_manual"],
                    current_tenant_id=tenant,
                    membership=case["membership"],
                    scopes=case["scopes"],
                )
            assert exc_info.value.code == case["expected_code"], case["case_id"]
            continue

        report = a11y_mod.verify_accessibility_acceptance(
            task_id=case["task_id"],
            axe_fixture=axe_input,
            manual_evidence=manual_evidence,
            substitute_automated_for_manual=case["substitute_automated_for_manual"],
            current_tenant_id=tenant,
            membership=case["membership"],
            scopes=case["scopes"],
        )
        expected = case["expected"]
        assert report["acceptance_ready"] is expected["acceptance_ready"], case["case_id"]
        assert report["acceptance_status"] == expected["acceptance_status"], case["case_id"]
        assert report["blocking_reason"] == expected["blocking_reason"], case["case_id"]
        if "can_substitute_for_device_evidence" in expected:
            assert (
                report["can_substitute_for_device_evidence"]
                is expected["can_substitute_for_device_evidence"]
            ), case["case_id"]
        if "manual_status" in expected:
            assert report["manual"]["status"] == expected["manual_status"], case["case_id"]
        if "failed_checks" in expected:
            assert report["manual"]["failed_checks"] == sorted(expected["failed_checks"]), case["case_id"]
        if "unexercised_checks" in expected:
            assert (
                report["manual"]["unexercised_checks"] == sorted(expected["unexercised_checks"])
            ), case["case_id"]
        if "missing_checks" in expected:
            assert report["manual"]["missing_checks"] == sorted(expected["missing_checks"]), case["case_id"]

    for case in ctrl["manual_validation_error_cases"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.evaluate_manual_checklist(case["evidence"])
        assert exc_info.value.code == case["expected_code"], case["case_id"]


def test_negative_control_boundary_and_fixture_validation() -> None:
    ctrl = _control("NC-A11Y-005-BOUNDARY-AND-FIXTURE-VALIDATION")
    assert ctrl["synthetic"] is True
    tenant_a = TENANTS["tenant_a"]
    axe_input = _build_axe_input(AXE_CASES_BY_ID["axe-pass-inventory-table"]["fixture"])
    manual_evidence = MANUAL_CASES_BY_ID["manual-pass-nvda-and-voiceover-macos"]["evidence"]

    for case in ctrl["ambiguous_error_cases"]:
        with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
            a11y_mod.build_verification_view(
                task_id="inventory-devices-table",
                axe_fixture=axe_input,
                manual_evidence=manual_evidence,
                current_tenant_id=tenant_a,
                membership={"status": "active", "tenant_id": tenant_a},
                scopes=["tenant:read"],
                http_status=case["http_status"],
                error_code=case["error_code"],
            )
        assert exc_info.value.code == case["expected_code"], case["case_id"]

    with tempfile.TemporaryDirectory() as tmp_dir:
        for case in ctrl["non_synthetic_fixture_payloads"]:
            tmp_path = Path(tmp_dir) / f"{case['case_id']}.json"
            tmp_path.write_text(json.dumps(case["payload"]), encoding="utf-8")
            with pytest.raises(a11y_mod.A11yVerificationError) as exc_info:
                a11y_mod.load_fixture(tmp_path)
            assert exc_info.value.code == case["expected_code"], case["case_id"]
