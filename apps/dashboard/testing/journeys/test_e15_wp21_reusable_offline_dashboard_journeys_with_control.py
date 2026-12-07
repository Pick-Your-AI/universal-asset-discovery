"""Offline tests for reusable dashboard journeys with controlled fixture backend (E15-21, #1154).

Stdlib-only (Python 3.12+); runs completely offline with synthetic fixtures.
Covers every acceptance criterion and testing requirement of UAD-E15-WP21-T01:
- Verifies inventory, catalog (hardware + software), history, consent, access
  denial, and export against the real E15 dashboard modules and controlled
  fixture backend;
- Exercises masked local fixture snapshots, pending/slow/empty/error states,
  and tenant switch isolation with stale async epoch fencing;
- Enforces three-collections separation (user_data, hardware_catalog,
  software_catalog), passive-only discovery, and zero BOINC/Folding@home
  workload dispatch;
- Preserves actual browser coverage limits and fails closed on misrepresentation;
- Verifies zero live sockets and exact contract doc table/fixture synchronization.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKAGES_DIR = ROOT / "packages"
for _p in (str(ROOT), str(PACKAGES_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

MODULE_NAME = "e15_wp21_reusable_offline_dashboard_journeys_with_control_model"
MODULE_PATH = HERE / f"{MODULE_NAME}.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


journeys = _load_module(MODULE_NAME, MODULE_PATH)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.consent.interface import (  # noqa: E402
    e15_wp18_show_grant_scope_source_and_revoke_consequences as consent_model,
)
from apps.dashboard.export.download import (  # noqa: E402
    e15_wp16_provide_tenant_scoped_bounded_export_with_warnin as export_model,
)

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e15-21-testing-journeys.md"


def _fixture() -> dict:
    return journeys.load_fixture(FIXTURE_PATH)


def _journey_by_id(fixture: dict, journey_id: str) -> dict:
    for j in fixture["journeys"]:
        if j["id"] == journey_id:
            return j
    raise KeyError(journey_id)


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_full_six_domain_journey_and_three_collections() -> None:
    fx = _fixture()
    report = journeys.run_journey(fx, _journey_by_id(fx, "full-six-domain-journey"))
    assert report["workload_dispatch_count"] == 0
    assert set(report["domains_covered"]) == {
        "inventory",
        "catalog",
        "history",
        "consent",
        "export",
    }

    steps = {s["step_id"]: s for s in report["steps"]}

    # 1. Inventory (E15-03, user_data): explicit unmanaged/offline/conflicting/unverified
    inv_view = steps["inv-ready"]["view"]
    assert inv_view["plane"] == "private_user_device"
    assert inv_view["collection"] == "user_data"
    assert inv_view["boundary"]["status"] == "ready"
    inv_items = inv_view["content"]["items"]
    assert len(inv_items) == 2
    assert inv_items[1]["scope_hint"]["management_status"] == "unmanaged"
    assert inv_items[1]["facts"]["os_version"]["status"] == "conflicting"
    assert inv_items[1]["facts"]["model"]["status"] == "unverified"
    assert inv_view["capabilities"] == journeys.PASSIVE_CAPABILITIES

    # 2. Catalog hardware (E15-05, hardware_catalog): unresolved revision + unknown spec
    hw_view = steps["cat-hw-ready"]["view"]
    assert hw_view["plane"] == "shared_catalog"
    assert hw_view["collection"] == "hardware_catalog"
    assert hw_view["content"]["unit_data"] == "excluded"
    hw_card = hw_view["content"]["cards"][0]
    assert hw_card["revision_summary"]["unresolved"] == 1
    assert "max_frequency" in hw_card["product"]["unknown_specifications"]
    assert any(
        spec["name"] == "base_frequency" and spec["value_status"] == "unknown"
        for spec in hw_card["product"]["specifications"]
    )

    # 3. Catalog software (E15-07, software_catalog): editions distinct, no unit counts
    sw_view = steps["cat-sw-ready"]["view"]
    assert sw_view["plane"] == "shared_catalog"
    assert sw_view["collection"] == "software_catalog"
    assert sw_view["content"]["unit_data"] == "excluded"
    sw_card = sw_view["content"]["cards"][0]
    assert sw_card["counts"] == "catalog_only"
    assert len(sw_card["editions"]) == 2
    assert sw_card["channel_summary"]["same_version_in_multiple_editions"] is True

    # 4. History (E15-10, user_data): late arrival & expired evidence withheld
    hist_view = steps["hist-ready"]["view"]
    assert hist_view["plane"] == "private_user_device"
    assert hist_view["collection"] == "user_data"
    entries = hist_view["content"]["timeline"]["entries"]
    assert len(entries) == 2
    assert entries[0]["history_id"] == "h2"
    assert entries[0]["late_arrival"]["is_late"] is True
    assert entries[0]["evidence"]["raw_ref_status"] == "expired"
    assert entries[0]["evidence"]["raw_ref_id"] is None

    # 5. Consent (E15-18, user_data): passive vs compute separated, zero dispatch
    consent_view = steps["consent-ready"]["view"]
    assert consent_view["plane"] == "private_user_device"
    assert consent_view["collection"] == "user_data"
    assert consent_view["workload_dispatch"]["emitted_count"] == 0
    assert consent_view["content"]["sections"]["passive_discovery"]["authorizes_work_execution"] is False
    assert consent_view["content"]["sections"]["compute_participation"]["opt_in_default_checked"] is False

    # 6. Export (E15-16, user_data): masked serial, CWE-1236 neutralized, receipt verified
    exp_view = steps["export-ready"]["view"]
    assert exp_view["plane"] == "private_user_device"
    assert exp_view["collection"] == "user_data"
    assert exp_view["content"]["receipt_verified"] == []
    bundle = exp_view["content"]["export_bundle"]
    assert bundle["receipt_provenance"]["raw_returned"] is False
    assert "serial_number" in bundle["receipt_provenance"]["masked_fields"]
    assert bundle["receipt_provenance"]["formula_cells_neutralized"] >= 1
    assert "'=SUM(1,2)" in bundle["payload_text"]

    # Every step produced a valid masked snapshot with WCAG 2.2 AA shell contract
    for s in report["steps"]:
        snap = s["snapshot"]
        assert snap["masked"] is True
        journeys.assert_snapshot_masked(snap)
        assert shell_a11y.validate_a11y_contract(snap["view"]["a11y"]) == ()


def test_pending_slow_empty_and_error_boundary_states() -> None:
    fx = _fixture()
    report = journeys.run_journey(fx, _journey_by_id(fx, "pending-slow-empty-error-journey"))
    steps = {s["step_id"]: s for s in report["steps"]}

    expected = {
        "inv-loading": ("loading", True, "polite", "status-region", None, False),
        "inv-slow": ("slow", True, "polite", "status-region", None, False),
        "inv-empty": ("empty", False, "polite", "main-content", None, False),
        "cat-rate-limited": ("error", False, "assertive", "alert-region", "UAD_RATE_LIMITED", True),
        "hist-unavailable": ("error", False, "assertive", "alert-region", "UAD_DEPENDENCY_UNAVAILABLE", True),
        "inv-not-found": ("error", False, "assertive", "alert-region", "UAD_RESOURCE_NOT_FOUND", False),
        "inv-unauthenticated": ("denied", False, "assertive", "alert-region", "UAD_AUTH_UNAUTHENTICATED", False),
    }
    for step_id, (b_status, busy, politeness, focus, code, retryable) in expected.items():
        snap = steps[step_id]["snapshot"]
        boundary = steps[step_id]["view"]["boundary"]
        assert snap["boundary_status"] == b_status, step_id
        assert snap["aria_busy"] is busy, step_id
        assert snap["politeness"] == politeness, step_id
        assert snap["focus"] == focus, step_id
        assert boundary["code"] == code, step_id
        assert boundary["retryable"] is retryable, step_id

    # Slow threshold boundary: 1499 ms stays loading, 1500 ms transitions to slow.
    b_1499 = journeys.resolve_boundary_state(loading=True, elapsed_ms=1499)
    b_1500 = journeys.resolve_boundary_state(loading=True, elapsed_ms=1500)
    assert b_1499["status"] == "loading" and b_1499["aria_busy"] is True
    assert b_1500["status"] == "slow" and b_1500["aria_busy"] is True


def test_tenant_switch_isolation_and_stale_async_fencing() -> None:
    fx = _fixture()
    report = journeys.run_journey(fx, _journey_by_id(fx, "tenant-switch-and-stale-async-journey"))
    steps = {s["step_id"]: s for s in report["steps"]}

    # Step 1: Tenant A sees only Tenant A's 2 devices.
    a_items = steps["tenant-a-inventory"]["view"]["content"]["items"]
    assert [i["display_name"] for i in a_items] == [
        "Example Alpha Laptop",
        "Example Beta Workstation",
    ]

    # Step 3: Switching A -> B purges private cache, clears selection, bumps epoch, keeps shared catalog.
    sw_ab = steps["switch-a-to-b"]["switch"]
    assert sw_ab["tenant_epoch"] == 2
    assert sw_ab["private_cache_keys"] == ()
    assert sw_ab["selected_key"] is None
    assert "catalog:hardware:all" in sw_ab["shared_cache_keys"]
    assert sw_ab["authorized"] is True

    # Step 4: Delayed async response from epoch 1 (Tenant A) is discarded fail closed.
    async_res = steps["stale-epoch1-async"]["async_delivery"]
    assert async_res["accepted"] is False
    assert async_res["discarded"] is True
    assert len(report["discarded_stale_responses"]) == 1

    # Step 5 & 6: Tenant B sees only Tenant B's device and history (zero Tenant A bleed).
    b_items = steps["tenant-b-inventory"]["view"]["content"]["items"]
    assert len(b_items) == 1
    assert b_items[0]["display_name"] == "Example Tenant B Node"
    b_hist = steps["tenant-b-history"]["view"]["content"]["timeline"]["entries"]
    assert len(b_hist) == 1 and b_hist[0]["history_id"] == "hb1"

    # Step 7 & 8: Switching B -> revoked Tenant C purges private cache and fails closed with zero items.
    sw_bc = steps["switch-b-to-revoked-c"]["switch"]
    assert sw_bc["tenant_epoch"] == 3
    assert sw_bc["private_cache_keys"] == ()
    assert sw_bc["authorized"] is False
    c_inv = steps["tenant-c-denied-inventory"]["view"]
    assert c_inv["access"]["status"] == "denied"
    assert c_inv["boundary"]["status"] == "denied"
    assert c_inv["boundary"]["announcement"]["aria_live"] == "assertive"
    assert c_inv["content"]["items"] == []


def test_access_denial_and_export_revocation() -> None:
    fx = _fixture()
    report = journeys.run_journey(fx, _journey_by_id(fx, "access-denial-journey"))
    for step in report["steps"]:
        view = step["view"]
        assert view["boundary"]["status"] == "denied", step["step_id"]
        assert view["boundary"]["announcement"]["aria_live"] == "assertive", step["step_id"]
        assert view["boundary"]["focus"] == "alert-region", step["step_id"]
        if "items" in view["content"]:
            assert view["content"]["items"] == [], step["step_id"]
        if "timeline" in view["content"]:
            assert view["content"]["timeline"] is None, step["step_id"]

    # Revoking an export between request and download fails closed with 403 export_revoked.
    backend = journeys.ControlledFixtureBackend(fx)
    tenant_a = fx["tenants"]["tenant_a"]
    with pytest.raises(export_model.ExportSecurityError) as exc_info:
        backend.run_export_action(
            tenant_id=tenant_a["tenant_id"],
            actor_spec=tenant_a["actor_admin"],
            action="request_and_download",
            action_params={
                "export_id": "exp_synthetic_revoked_01",
                "selected_fields": ["selection_key", "display_name"],
                "revoke_before_download": True,
            },
        )
    assert exc_info.value.code == "export_revoked"


def test_masked_local_fixture_snapshots_and_regression_diff() -> None:
    fx = _fixture()
    r_cat = journeys.run_journey(fx, _journey_by_id(fx, "tenant-switch-and-stale-async-journey"))
    actual_hw_snap = {s["step_id"]: s["snapshot"] for s in r_cat["steps"]}["shared-hw-catalog"]
    diff_ok = journeys.compare_masked_snapshots(
        actual_hw_snap, fx["pinned_snapshots"]["shared-hw-catalog"]
    )
    assert diff_ok == {"matched": True, "diff_count": 0, "diffs": []}

    r_deny = journeys.run_journey(fx, _journey_by_id(fx, "access-denial-journey"))
    actual_deny_snap = {s["step_id"]: s["snapshot"] for s in r_deny["steps"]}["deny-inventory"]
    diff_deny = journeys.compare_masked_snapshots(
        actual_deny_snap, fx["pinned_snapshots"]["deny-inventory"]
    )
    assert diff_deny == {"matched": True, "diff_count": 0, "diffs": []}

    # Mutating a pinned snapshot produces an explicit structural diff.
    mutated = copy.deepcopy(actual_hw_snap)
    mutated["boundary_status"] = "empty"
    drift = journeys.compare_masked_snapshots(
        mutated, fx["pinned_snapshots"]["shared-hw-catalog"]
    )
    assert drift["matched"] is False
    assert drift["diff_count"] >= 1
    assert any(d["path"] == "$.boundary_status" for d in drift["diffs"])

    # Masking strips raw/credentials and masks restricted unit fields + inline UUID/MAC/email.
    raw_input = {
        "serial_number": "SYNTHETIC-SERIAL-99",
        "mac_address": "02:00:00:00:00:99",
        "email": "example@example.invalid",
        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "cursor": "opaque-cursor-placeholder",
        "raw_payload": "{\"secret\": \"placeholder\"}",
        "api_key": "test-placeholder-key",
        "selection_key": "dev_0123456789abcdef0123456789abcde1",
        "note": "Device uuid 11111111-1111-4111-8111-111111111101 email test@example.invalid",
    }
    masked, summary = journeys.mask_snapshot_payload(raw_input)
    journeys.assert_snapshot_masked(masked)
    assert masked["serial_number"] == journeys.MASK_VALUE
    assert masked["cursor"] == journeys.CURSOR_MASK_VALUE
    assert masked["selection_key"] == "dev_0123456789abcdef0123456789abcde1"
    assert "raw_payload" not in masked and "api_key" not in masked
    assert summary["raw_returned"] is False
    assert set(summary["stripped_keys"]) == {"api_key", "raw_payload"}


def test_negative_controls_fail_closed() -> None:
    fx = _fixture()
    backend = journeys.ControlledFixtureBackend(fx)
    tenant_a = fx["tenants"]["tenant_a"]
    session = journeys.DashboardJourneySession(
        backend,
        tenant_id=tenant_a["tenant_id"],
        authorized_tenants=[tenant_a["tenant_id"]],
        scopes=["tenant:read", "catalog:read", "consent:read", "consent:write", "privacy:export"],
        membership=tenant_a["membership"],
        actor_spec=tenant_a["actor_admin"],
    )

    # 1. shared-catalog-rejects-tenant-context
    with pytest.raises(journeys.JourneySecurityError) as exc1:
        session.navigate_catalog(kind="hardware", pass_tenant_context=True)
    assert exc1.value.code == "tenant_context_on_shared_catalog"

    # 2. shared-catalog-rejects-unit-record
    with pytest.raises(journeys.JourneySecurityError) as exc2:
        session.navigate_catalog(
            kind="hardware",
            override_catalog_doc={"serial_number": "SYNTHETIC-LEAK-01"},
        )
    assert exc2.value.code == "unit_record_in_shared_catalog"

    # 3. consent-rejects-bundled-compute
    with pytest.raises(consent_model.ConsentInterfaceSecurityError) as exc3:
        session.navigate_consent(
            action="grant",
            action_params={
                "grant_id": "grant-synthetic-bundled-fail",
                "purpose": "passive_discovery",
                "scope_type": "tenant",
                "source": {
                    "origin_channel": "dashboard_ui",
                    "actor_role": "tenant_admin",
                    "actor_label": "Synthetic Org Admin",
                    "source_id": "src_synthetic_dashboard",
                    "source_record_id": "rec-synthetic-fail",
                    "collector_version": "ui-synthetic-1.0.0",
                    "schema_version": "1.0.0",
                    "verification_state": "verified",
                    "confidence_tier": "verified",
                },
                "bundle_with_compute": True,
                "confirmed": True,
            },
        )
    assert exc3.value.code == "bundled_consent_forbidden"
    assert backend.dispatch_sink.count == 0

    # 4. export-rejects-collector-principal
    with pytest.raises(export_model.ExportSecurityError) as exc4:
        session.navigate_export(
            action="request_and_download",
            actor_override=tenant_a["actor_collector"],
            action_params={"export_id": "exp_synthetic_collector_denied"},
        )
    assert exc4.value.code == "collector_principal_forbidden"

    # 5. snapshot-rejects-unmasked-restricted-field
    with pytest.raises(journeys.JourneySecurityError) as exc5:
        journeys.assert_snapshot_masked({"serial_number": "SYNTHETIC-UNMASKED"})
    assert exc5.value.code == "unmasked_restricted_field"

    # 6. snapshot-rejects-raw-payload-leak
    with pytest.raises(journeys.JourneySecurityError) as exc6:
        journeys.assert_snapshot_masked({"raw_payload": "synthetic-raw"})
    assert exc6.value.code == "snapshot_private_leak_detected"

    # 7. coverage-rejects-live-browser-claim
    with pytest.raises(journeys.JourneySecurityError) as exc7:
        session.coverage_report(claim_live_browser=True)
    assert exc7.value.code == "browser_coverage_limit_misrepresented"

    # 8. boundary-rejects-ambiguous-error-code
    with pytest.raises(journeys.JourneySecurityError) as exc8:
        journeys.resolve_boundary_state(http_status=403, error_code="UAD_AUTH_UNAUTHENTICATED")
    assert exc8.value.code == "ambiguous_error_mapping"


def test_browser_coverage_limits_preserved_honestly() -> None:
    fx = _fixture()
    report = journeys.run_journey(fx, _journey_by_id(fx, "full-six-domain-journey"))
    cov = report["browser_coverage"]
    assert cov["browser_engine"] == journeys.BROWSER_ENGINE_ID
    assert cov["live_browser_verified"] is False
    assert cov["limits_preserved"] is True
    assert cov["exercised_count"] == 7
    assert cov["unexercised_count"] == 6
    unexercised_names = {entry["capability"] for entry in cov["unexercised"]}
    assert unexercised_names == {
        "live_dom_rendering",
        "css_computed_layout_and_breakpoints",
        "visual_pixel_contrast_and_focus_ring",
        "real_pointer_and_focus_events",
        "real_screen_reader_audio",
        "live_http_network_and_cookies",
    }

    with pytest.raises(journeys.JourneySecurityError) as exc_info:
        journeys.evaluate_browser_coverage(
            claimed_exercised_override=["live_dom_rendering"]
        )
    assert exc_info.value.code == "browser_coverage_limit_misrepresented"


def test_no_network_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(*args, **kwargs):
        raise AssertionError("live network access is forbidden in offline dashboard journeys")

    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket.socket, "connect", _refuse)

    fx = _fixture()
    for journey_spec in fx["journeys"]:
        report = journeys.run_journey(fx, journey_spec)
        assert report["workload_dispatch_count"] == 0


def test_contract_doc_tables_and_fixture_cases_in_sync() -> None:
    text = DOC_PATH.read_text(encoding="utf-8")
    fx = _fixture()

    assert _block(text, "DOMAIN TABLE") == journeys.render_domain_table()
    assert _block(text, "BOUNDARY TABLE") == journeys.render_boundary_table()
    assert _block(text, "COVERAGE TABLE") == journeys.render_coverage_table()
    assert _block(text, "CASE TABLE") == journeys.render_case_table(fx)

    for j in fx["journeys"]:
        assert j["id"] in text, j["id"]
    for n in fx["negative_controls"]:
        assert n["id"] in text, n["id"]
