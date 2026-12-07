"""Offline contract tests for UAD-E18-WP21-T01 (#1407) and ST01 (#1428).

Exercises the local browser DOM/AXTree accessibility harness against synthetic
inventory, filter, consent, modal return-focus, boundary, nonvisual missingness/
provenance, WCAG local scan, manual screen-reader gap, three-collection, and
unsupported-input requirements.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp21_verify_keyboard_navigation_annou.py"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "e18" / "e18-wp21-keyboard-navigation-a11y.json"
)
LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_verifier() -> Any:
    name = "e18_wp21_verify_keyboard_navigation_annou"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


v = _load_verifier()
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE: dict[str, Any] = json.loads(FIXTURE_TEXT)


def _fresh_verifier(execution_grade: str = "offline-synthetic") -> Any:
    return v.KeyboardAccessibilityContractVerifier(
        fixture=FIXTURE, execution_grade=execution_grade
    )


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, repo invariants, and offline I/O guard
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repo_invariants() -> None:
    assert FIXTURE["issue"] == 1407
    assert FIXTURE["subtask_issue"] == 1428
    assert FIXTURE["work_item"] == "UAD-E18-WP21-T01"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP21-T01-ST01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP21"
    assert FIXTURE["parent_issue"] == 1385
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert set(FIXTURE["allowed_execution_grades"]) == set(v.ALLOWED_EXECUTION_GRADES)

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "uad" / "e18" / "__init__.py").exists()
    assert LOCAL_PATH_RE.search(FIXTURE_TEXT) is None
    assert LOCAL_PATH_RE.search(VERIFIER_PATH.read_text(encoding="utf-8")) is None


def test_local_browser_io_guard_blocks_network_subprocesses_and_credentials() -> None:
    with v.LocalBrowserIoGuard() as guard:
        with pytest.raises(PermissionError, match="live network disabled"):
            socket.create_connection(("192.0.2.10", 443), timeout=1)
        with pytest.raises(PermissionError, match="live network disabled"):
            urllib.request.urlopen("https://example.invalid/dashboard")
        with pytest.raises(PermissionError, match="subprocess execution disabled"):
            subprocess.run(["echo", "synthetic"], check=False)
        with pytest.raises(PermissionError, match="credential file read blocked"):
            open("/tmp/synthetic-id_rsa.pem", encoding="utf-8")

    assert guard.external_io_count == 4


# ---------------------------------------------------------------------------
# 2. Keyboard-only Tab / Shift+Tab order and accessible names
# ---------------------------------------------------------------------------


def test_keyboard_only_tab_and_shift_tab_order_with_programmatic_names() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()
    order = harness.tab_order()

    assert order[0] == "skip-to-main"
    assert "filter-platform-select" in order
    assert "filter-management-select" in order
    assert "filter-apply-btn" in order
    assert "filter-reset-btn" in order
    assert f"inv-row-{FIXTURE['selection_keys']['device_alpha']}" in order
    assert f"inv-inspect-{FIXTURE['selection_keys']['device_alpha']}" in order
    assert any(nid.startswith("consent-compute-optin-") for nid in order)
    assert any(nid.startswith("consent-revoke-") for nid in order)

    # Walk the entire Tab ring and verify exact wraparound & reverse Shift+Tab.
    visited: list[str] = [harness.active_focus_id]
    for _ in range(len(order) - 1):
        res = harness.press_key("Tab")
        visited.append(res["focus"])
    assert visited == order

    # Wrap around back to skip-to-main, then reverse via Shift+Tab.
    assert harness.press_key("Tab")["focus"] == order[0]
    assert harness.press_key("Shift+Tab")["focus"] == order[-1]

    # Verify every AXTree focusable node has a clean programmatic accessible name.
    for ax_node in harness.ax_tree():
        if ax_node["focusable"]:
            name = ax_node["ax_name"].strip()
            assert name
            assert name.lower() not in v.GENERIC_INACCESSIBLE_NAMES
            v.assert_non_private_a11y_text(name, where=ax_node["node_id"])


def test_roving_tabindex_and_row_keyboard_navigation_announcements() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()
    alpha_row = f"inv-row-{FIXTURE['selection_keys']['device_alpha']}"
    beta_row = f"inv-row-{FIXTURE['selection_keys']['device_beta']}"
    gamma_row = f"inv-row-{FIXTURE['selection_keys']['device_gamma']}"
    delta_row = f"inv-row-{FIXTURE['selection_keys']['device_delta']}"

    harness.focus_element(alpha_row)
    res_down = harness.press_key("ArrowDown")
    assert res_down["focus"] == beta_row
    assert res_down["row_snapshot"]["active_row_key"] == FIXTURE["selection_keys"]["device_beta"]
    assert res_down["row_snapshot"]["announcement"]["aria_live"] == "polite"
    assert "Synthetic Beta Workstation" in res_down["row_snapshot"]["announcement"]["message"]

    # Sorted ascending by display_name: Alpha, Beta, Delta, Gamma
    res_delta = harness.press_key("ArrowDown")
    assert res_delta["focus"] == delta_row
    assert "Unobserved" in res_delta["row_snapshot"]["announcement"]["message"]
    assert "Partial provenance" in res_delta["row_snapshot"]["announcement"]["message"]

    res_end = harness.press_key("End")
    assert res_end["focus"] == gamma_row
    assert "Unverified" in res_end["row_snapshot"]["announcement"]["message"]

    res_home = harness.press_key("Home")
    assert res_home["focus"] == alpha_row
    res_enter = harness.press_key("Enter")
    assert res_enter["row_snapshot"]["selected_row_key"] == FIXTURE["selection_keys"]["device_alpha"]
    assert "Selected" in res_enter["row_snapshot"]["announcement"]["message"]


# ---------------------------------------------------------------------------
# 3. Inventory filters, chip removal, consent controls, and modal return focus
# ---------------------------------------------------------------------------


def test_inventory_filters_and_chip_removal_announce_and_manage_focus() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()

    res = harness.apply_inventory_filter("platform=macos")
    assert res["status"] == "ready"
    assert res["count"] == 2
    assert res["announcement"]["aria_live"] == "polite"
    assert res["announcement"]["role"] == "status"
    assert "Showing 2 device(s)." in res["announcement"]["message"]

    chips = harness.filter_controller.filter_state.chips()
    assert len(chips) == 1
    chip_id = chips[0].to_dict()["chip_id"]
    chip_node_id = f"chip-remove-{chip_id}"
    assert chip_node_id in harness.tab_order()

    # Activate chip removal via keyboard Enter.
    harness.focus_element(chip_node_id)
    removed = harness.press_key("Enter")
    assert removed["count"] == 4
    assert removed["focus"] == "filter-reset-btn"
    assert removed["announcement"]["aria_live"] == "polite"
    assert "Showing 4 device(s)." in removed["announcement"]["message"]


def test_empty_filter_result_announces_polite_empty_state() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()
    res = harness.apply_inventory_filter("platform=windows")
    assert res["status"] == "empty"
    assert res["count"] == 0
    assert res["announcement"]["aria_live"] == "polite"
    assert res["announcement"]["role"] == "status"


def test_provenance_modal_traps_tab_and_returns_focus_on_escape() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()
    trigger_id = f"inv-inspect-{FIXTURE['selection_keys']['device_alpha']}"
    harness.focus_element(trigger_id)

    opened = harness.press_key("Enter")
    assert opened["modal_id"] == "provenance-modal"
    assert opened["return_focus_id"] == trigger_id
    assert opened["announcement"]["aria_live"] == "polite"

    # While modal is open, Tab must only cycle inside modal controls (background inert).
    modal_order = harness.tab_order()
    assert modal_order == ["provenance-modal-confirm", "provenance-modal-close"]
    assert harness.press_key("Tab")["focus"] == "provenance-modal-close"
    assert harness.press_key("Tab")["focus"] == "provenance-modal-confirm"

    # WCAG scan passes with modal open (dialog named, background inert).
    modal_scan = harness.run_wcag_scan()
    assert modal_scan["automated_status"] == "passed", modal_scan

    # Escape closes modal and restores focus to exact trigger button.
    closed = harness.press_key("Escape")
    assert closed["closed_modal_id"] == "provenance-modal"
    assert closed["focus"] == trigger_id
    assert closed["focus_recovered"] is False
    assert "skip-to-main" in harness.tab_order()


def test_consent_controls_separate_opt_in_zero_dispatch_and_modal_return_focus() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()

    compute_gid = "grant-synthetic-compute-denied-02"
    checkbox_id = f"consent-compute-optin-{compute_gid}"
    grant_btn_id = f"consent-grant-{compute_gid}"
    revoke_btn_id = "consent-revoke-grant-synthetic-passive-tenant-01"

    # 1. Compute opt-in checkbox starts unchecked (passive discovery only).
    checkbox_ax = next(n for n in harness.ax_tree() if n["node_id"] == checkbox_id)
    assert checkbox_ax["aria_checked"] is False

    # 2. Attempting compute grant via confirmation modal WITHOUT checking opt-in fails closed.
    harness.focus_element(grant_btn_id)
    harness.press_key("Enter")
    with pytest.raises(v.consent_model.ConsentInterfaceSecurityError) as exc_info:
        harness.close_modal(confirmed=True)
    assert exc_info.value.code == "explicit_workload_opt_in_required"
    assert harness.consent_controller.dispatch_sink.count == 0

    # Reset modal cleanly via Escape and confirm return focus.
    esc = harness.press_key("Escape")
    assert esc["focus"] == grant_btn_id

    # 3. Toggle explicit compute opt-in via Space (still emits zero workload dispatch).
    harness.focus_element(checkbox_id)
    toggled = harness.press_key("Space")
    assert toggled["aria_checked"] is True
    assert toggled["workload_dispatch_count"] == 0

    # 4. Confirm compute consent in modal -> succeeds with zero workload dispatch, returns focus.
    harness.focus_element(grant_btn_id)
    harness.press_key("Enter")
    confirmed = harness.press_key("Enter")  # focus starts on modal-confirm
    assert confirmed["confirmed"] is True
    assert confirmed["workload_dispatch_count"] == 0
    assert confirmed["focus"] == grant_btn_id
    assert any(
        item["grant_id"] == f"{compute_gid}-regranted" and item["status"] == "active"
        for item in harness.consent_doc["items"]
    )
    assert harness.consent_controller.dispatch_sink.count == 0

    # 5. Revoke passive consent with Cancel (Escape) -> returns focus cleanly to trigger.
    harness.focus_element(revoke_btn_id)
    harness.press_key("Enter")
    cancelled = harness.press_key("Escape")
    assert cancelled["confirmed"] is False
    assert cancelled["focus"] == revoke_btn_id
    assert cancelled["focus_recovered"] is False
    assert harness.consent_controller.dispatch_sink.count == 0


def test_modal_return_focus_recovers_safely_when_trigger_row_disappears() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()
    linux_trigger = f"inv-inspect-{FIXTURE['selection_keys']['device_gamma']}"
    harness.focus_element(linux_trigger)
    harness.press_key("Enter")
    assert harness.modal_state is not None

    # Filter out Linux rows while modal was open, then close modal.
    harness.filter_controller.apply_filters("platform=macos")
    closed = harness.close_modal(confirmed=False)
    assert closed["intended_return_focus_id"] == linux_trigger
    assert closed["focus_recovered"] is True
    assert closed["focus"] == "filter-reset-btn"
    assert closed["announcement"]["status"] == "row_mutation"
    assert closed["announcement"]["aria_live"] == "polite"


# ---------------------------------------------------------------------------
# 4. Nonvisual missingness, provenance & data freshness badges (ST01 #1428)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["nonvisual_missingness_cases"],
    ids=[c["case_id"] for c in FIXTURE["nonvisual_missingness_cases"]],
)
def test_nonvisual_missingness_and_freshness_badges_positive(case: dict[str, Any]) -> None:
    res = v.evaluate_nonvisual_badge(case)
    assert res["valid"] is True, res
    assert res["issues"] == []
    assert res["visible_label"] == res["ax_name"]
    assert res["non_color_only"] is True


@pytest.mark.parametrize(
    "case",
    FIXTURE["negative_nonvisual_cases"],
    ids=[c["case_id"] for c in FIXTURE["negative_nonvisual_cases"]],
)
def test_nonvisual_missingness_and_freshness_badges_reject_bad_inputs(case: dict[str, Any]) -> None:
    res = v.evaluate_nonvisual_badge(case)
    assert res["valid"] is False
    assert case["expected_issue"] in res["issues"]


def test_rendered_inventory_badges_enforce_timestamp_or_unknown_and_no_color_only() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()
    badges = harness.collect_nonvisual_badges()

    # 4 inventory rows + 4 sources = 8 rendered badges
    assert len(badges) == 8
    statuses_seen = {b["status_value"] for b in badges}
    assert {"fresh", "stale", "unknown", "denied", "unsupported"} <= statuses_seen

    for badge in badges:
        res = v.evaluate_nonvisual_badge(badge)
        assert res["valid"] is True, (badge, res)
        assert badge["non_color_only"] is True
        assert badge["visible_label"] == badge["ax_name"]
        if badge["status_value"] in {"fresh", "stale"}:
            assert v.ISO_UTC_RE.search(badge["ax_name"]) is not None
        else:
            assert "unknown" in badge["ax_name"].lower()


# ---------------------------------------------------------------------------
# 5. Boundary states, tenant switch isolation, and fail-closed access
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["boundary_cases"],
    ids=[c["case_id"] for c in FIXTURE["boundary_cases"]],
)
def test_boundary_states_emit_correct_politeness_busy_and_focus(case: dict[str, Any]) -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()
    harness.announcements.clear()
    harness.refresh_views(
        loading=case["loading"],
        elapsed_ms=case["elapsed_ms"],
        http_status=case["http_status"],
        error_code=case["error_code"],
        force_empty=case.get("force_empty", False),
    )

    boundary = harness.boundary_state
    assert boundary["status"] == case["expected_status"]
    assert boundary["aria_busy"] is case["expected_aria_busy"]
    assert boundary["focus"] == case["expected_focus"]
    assert boundary["announcement"]["aria_live"] == case["expected_politeness"]
    assert boundary["announcement"]["role"] == case["expected_role"]

    # Ensure zero leaked private identifiers or stack traces in announcements.
    for ann in harness.announcements:
        v.assert_non_private_a11y_text(ann["message"], where="boundary.announcement")


def test_revoked_and_expired_membership_fail_closed_and_tenant_switch_purges_state() -> None:
    verifier = _fresh_verifier()

    revoked_harness = verifier.new_harness(membership_key="tenant_a_revoked")
    assert revoked_harness.boundary_state["status"] == "denied"
    assert revoked_harness.boundary_state["announcement"]["aria_live"] == "assertive"
    assert revoked_harness.inventory_doc["content"]["items"] == []

    expired_harness = verifier.new_harness(membership_key="tenant_a_expired")
    assert expired_harness.boundary_state["status"] == "denied"
    assert expired_harness.inventory_doc["content"]["items"] == []

    # Open modal on tenant_a, then swap to tenant_b -> modal closed & private state purged.
    active_harness = verifier.new_harness()
    active_harness.focus_element(f"inv-inspect-{FIXTURE['selection_keys']['device_alpha']}")
    active_harness.press_key("Enter")
    assert active_harness.modal_state is not None

    swapped = active_harness.swap_tenant(
        FIXTURE["tenants"]["tenant_b"],
        membership=FIXTURE["memberships"]["tenant_b_active"],
        scopes=("tenant:read", "consent:read"),
    )
    assert active_harness.modal_state is None
    assert swapped["inventory_count"] == 1
    row_keys = {r["selection_key"] for r in active_harness.inventory_doc["content"]["items"]}
    assert FIXTURE["selection_keys"]["device_alpha"] not in row_keys


# ---------------------------------------------------------------------------
# 6. Automated WCAG local scan, manual screen-reader gaps, and negative controls
# ---------------------------------------------------------------------------


def test_automated_wcag_local_scan_passes_and_rejects_broken_controls() -> None:
    verifier = _fresh_verifier()
    harness = verifier.new_harness()
    report = harness.run_wcag_scan()
    assert report["standard"] == "wcag22aa"
    assert report["automated_status"] == "passed", report
    assert report["violation_count"] == 0
    assert report["can_substitute_for_manual_screen_reader"] is False

    # Inject broken DOM nodes: missing name, small target, obscured focus, color-only, bad modal.
    broken_nodes = copy.deepcopy(harness.dom_nodes)
    broken_nodes.append(
        v.DomNode(
            node_id="broken-btn",
            tag="button",
            role="button",
            accessible_name="",
            visible_label="",
            target_size_px=24,
            focus_obscured=True,
            text_contrast_ratio=2.1,
            non_color_only=False,
        )
    )
    bad_report = v.run_wcag_local_scan(
        dom_nodes=broken_nodes,
        announcements=harness.announcements,
        badges=harness.collect_nonvisual_badges(),
        a11y_contract=harness.consent_doc["a11y"],
        modal_open=True,  # modal_open=True while no dialog node and background not inert
    )
    assert bad_report["automated_status"] == "failed"
    codes = {viol["code"] for viol in bad_report["violations"]}
    assert {
        "missing_accessible_name",
        "target_too_small",
        "focus_obscured",
        "text_contrast_low",
        "color_only_control",
        "missing_modal_dialog",
        "background_not_inert_during_modal",
    } <= codes


def test_manual_screen_reader_gaps_recorded_and_non_substitutable() -> None:
    gap_report = v.build_manual_screen_reader_gap_report(FIXTURE["manual_screen_reader_gaps"])
    assert gap_report["manual_screen_reader_required"] is True
    assert gap_report["can_substitute_for_manual_screen_reader"] is False
    assert gap_report["gap_count"] == 4
    assert set(gap_report["profiles_with_gaps"]) == {
        "jaws_edge_windows",
        "nvda_firefox_windows",
        "talkback_chrome_android",
        "voiceover_safari_macos",
    }
    assert all(not g["automated_covered"] for g in gap_report["gaps"])


# ---------------------------------------------------------------------------
# 7. Three-collections separation & explicit unsupported input recording
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("collection", ["hardware_catalog", "software_catalog"])
@pytest.mark.parametrize(
    "unit_key",
    ["device_id", "tenant_id", "owner_subject_id", "serial_number", "raw_payload"],
)
def test_shared_catalog_collections_reject_unit_identifiers(
    collection: str, unit_key: str
) -> None:
    bad_record = {"catalog_id": "cat-synthetic-001", unit_key: "synthetic-unit-marker"}
    with pytest.raises(v.UnsupportedAccessibilityInputError) as exc_info:
        v.validate_collection_boundary(collection, bad_record)
    assert exc_info.value.code == "catalog_unit_identifier_prohibited"


@pytest.mark.parametrize(
    "bad_grade",
    ["live-production", "real-user-browser", "unapproved-external-runner"],
)
def test_unapproved_execution_grades_fail_closed(bad_grade: str) -> None:
    with pytest.raises(v.UnsupportedAccessibilityInputError) as exc_info:
        _fresh_verifier(execution_grade=bad_grade)
    assert exc_info.value.code == "unsupported_execution_grade_or_live_target"
    assert exc_info.value.unverified_fields == ("execution_grade_attestation",)


def test_unsupported_inputs_are_explicitly_recorded() -> None:
    verifier = _fresh_verifier()
    recorded = [
        verifier.record_unsupported_entry(entry)
        for entry in FIXTURE["unsupported_inputs"]
    ]
    assert len(recorded) == len(FIXTURE["unsupported_inputs"])
    for rec, expected in zip(recorded, FIXTURE["unsupported_inputs"]):
        assert rec.input_id == expected["input_id"]
        assert rec.disposition == "unsupported"
        assert rec.accepted is False
        assert rec.reason_code == expected["expected_reason"]
        assert list(rec.unverified_fields) == expected["unverified_fields"]


# ---------------------------------------------------------------------------
# 8. End-to-end verifier summary
# ---------------------------------------------------------------------------


def test_end_to_end_keyboard_accessibility_verifier_passes() -> None:
    verifier = _fresh_verifier(execution_grade="approved-isolated-runner")
    summary = verifier.verify_all()
    assert summary["valid"] is True, summary
    assert summary["execution_grade"] == "approved-isolated-runner"
    assert summary["external_io_count"] == 0
    assert summary["workload_dispatch_count"] == 0
    assert summary["wcag_scan"]["automated_status"] == "passed"
    assert summary["modal_wcag_scan"]["automated_status"] == "passed"
    assert summary["nonvisual_summary"]["positive_passed"] is True
    assert summary["nonvisual_summary"]["negative_caught"] is True
    assert summary["catalog_records_checked"] == 4
    assert summary["manual_screen_reader_gaps"]["gap_count"] == 4
    assert summary["manual_screen_reader_gaps"]["can_substitute_for_manual_screen_reader"] is False
    assert summary["unsupported_inputs_recorded"] == len(FIXTURE["unsupported_inputs"])
