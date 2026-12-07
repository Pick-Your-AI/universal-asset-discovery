"""Offline contract tests for UAD-E18-WP16-T01 (#1358), parent WP16 (#1337),
and subtask UAD-E18-WP16-T01-ST01 (#1380).

Verifies:
  1. Simulated authorized managed-device responses (supervised iPhone/Shared iPad
     and BYOD User Enrollment) vs disabled/denied/deferred management routes vs
     unmanaged sandbox and app-scoped simulator public app-context fixtures.
  2. Distinct coverage labels across consented management payload, disabled
     route, and app-scoped simulator cases.
  3. Unmanaged devices and absent managed data NEVER claim fleet-wide app
     inventory and yield explicit ``unknown``, never an empty complete list.
  4. Management/report timing (ST01): feeding two synthetic managed snapshots
     with distinct observed and ingest times keeps older evidence attached to
     its snapshot and marks the delayed result ``stale``, with exact boundary
     coverage and append-only lineage.
  5. Three-collections boundaries (`user_data` vs `hardware_catalog` /
     `software_catalog`), tenant isolation, redaction by name only, passive-only
     refusal of device-control/compute commands, and explicit recording of
     unsupported inputs.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp16_verify_managed_app_scoped_apple.py"
)
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "platform-support" / "e18-wp16-apple-mobile-inventory.json"
)
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_verifier() -> Any:
    mod_name = "e18_wp16_verify_managed_app_scoped_apple"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_verifier()
FIXTURE: dict[str, Any] = V.load_fixture(FIXTURE_PATH)
SURFACE_CASES: list[dict[str, Any]] = FIXTURE["surface_cases"]
CASE_BY_ID: dict[str, dict[str, Any]] = {c["case_id"]: c for c in SURFACE_CASES}


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any code attempts live sockets or subprocess execution."""
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", _deny("socket.socket.connect"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Fixture hygiene, repo boundaries, and platform-matrix integrity
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repo_invariants() -> None:
    assert FIXTURE["work_item"] == "UAD-E18-WP16-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP16"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP16-T01-ST01"
    assert FIXTURE["issue"] == 1358
    assert FIXTURE["parent_issue"] == 1337
    assert FIXTURE["subtask_issue"] == 1380
    assert V.verify_fixture_hygiene(FIXTURE) == []

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    apple_rows = {
        row["platform"]: row
        for row in matrix["platforms"]
        if row["platform"] in {"iPhone", "iPad"}
    }
    assert set(apple_rows) == {"iPhone", "iPad"}
    for platform_name, row in apple_rows.items():
        assert row["status"] == "not-yet-verified", platform_name
        assert row["evidence"] is None, platform_name


# ---------------------------------------------------------------------------
# 2. Surface cases: consented MDM, disabled routes, unmanaged, simulator
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    SURFACE_CASES,
    ids=[c["case_id"] for c in SURFACE_CASES],
)
def test_surface_case_matches_contract(
    case: dict[str, Any], _block_network_and_subprocesses: list[str]
) -> None:
    report = V.evaluate_surface_case(case)
    expected = case["expected"]

    assert report.coverage_label == expected["coverage_label"]
    assert report.status == expected["status"]
    assert report.collection == "user_data"
    assert report.platform_matrix_status == "not-yet-verified"
    assert report.fleet_app_inventory_claimed is expected["fleet_app_inventory_claimed"]
    assert report.fleet_app_inventory_state == expected["fleet_app_inventory_state"]
    assert (
        report.installed_applications_complete
        is expected["installed_applications_complete"]
    )
    assert (
        report.cross_app_inventory_supported
        is expected["cross_app_inventory_supported"]
    )
    assert report.uninstall_inferred is expected["uninstall_inferred"] is False
    assert report.attestation == expected["attestation"] == "not_inventory"
    assert list(report.partial_reasons) == expected["partial_reasons"]
    assert list(report.redacted_fields) == expected["redacted_fields"]
    assert report.zero_device_control_commands is True
    assert report.passive_discovery_only is True
    assert report.compute_opt_in_granted is False

    # Catalog projection must stay unit-free and unlinked.
    assert report.catalog_projection["catalog_id"] is None
    assert report.catalog_projection["match_confidence"] is None
    proj_text = json.dumps(report.catalog_projection)
    for forbidden in ("EXAMPLE-IOS-UDID", "EXAMPLE-IPAD-UDID", "EXAMPLE-IOS-SERIAL", "EXAMPLE-BYOD-ENROLL"):
        assert forbidden not in proj_text
    assert case["tenant_id"] not in proj_text
    assert case["device_id"] not in proj_text

    if expected["expected_app_ids"] and report.installed_applications is not None:
        observed_ids = [app["Identifier"] for app in report.installed_applications]
        assert observed_ids == expected["expected_app_ids"]
    elif expected["expected_app_ids"] and report.app_scoped_context is not None:
        assert [report.app_scoped_context["bundle_identifier"]] == expected[
            "expected_app_ids"
        ]

    assert _block_network_and_subprocesses == []


def test_distinct_coverage_labels_across_consented_disabled_and_simulator_cases() -> None:
    """Testing requirement: compare consented, disabled route, and simulator labels."""
    consented_supervised = V.evaluate_surface_case(
        CASE_BY_ID["consented-managed-supervised-iphone"]
    )
    consented_byod = V.evaluate_surface_case(
        CASE_BY_ID["consented-managed-byod-ipad-managed-apps-only"]
    )
    disabled_route = V.evaluate_surface_case(CASE_BY_ID["disabled-management-route-iphone"])
    denied_route = V.evaluate_surface_case(CASE_BY_ID["denied-management-route-error-chain-ipad"])
    unmanaged_sandbox = V.evaluate_surface_case(CASE_BY_ID["unmanaged-device-sandbox-iphone"])
    app_sim_ios = V.evaluate_surface_case(CASE_BY_ID["app-scoped-simulator-ios"])
    app_sim_ipados = V.evaluate_surface_case(CASE_BY_ID["app-scoped-simulator-ipados"])

    labels = {
        consented_supervised.coverage_label,
        consented_byod.coverage_label,
        disabled_route.coverage_label,
        denied_route.coverage_label,
        unmanaged_sandbox.coverage_label,
        app_sim_ios.coverage_label,
    }
    assert len(labels) == 6
    assert app_sim_ios.coverage_label == app_sim_ipados.coverage_label == "app_scoped_simulator"
    assert consented_supervised.execution_grade == "offline-synthetic"
    assert app_sim_ios.execution_grade == "emulator"
    assert app_sim_ios.fixture_tier == "F2-emulator-sandbox"
    assert app_sim_ios.app_scoped_context is not None
    assert app_sim_ios.app_scoped_context["is_simulator"] is True
    assert app_sim_ios.app_scoped_context["scope_boundary"] == "app_container_only"


def test_unmanaged_and_absent_managed_data_yield_unknown_never_empty_complete_list() -> None:
    """Acceptance criterion: never claim fleet-wide inventory on unmanaged devices;
    absent managed data yields unknown, not an empty complete list.
    """
    absent_cases = [
        "disabled-management-route-iphone",
        "denied-management-route-error-chain-ipad",
        "deferred-management-route-not-now-iphone",
        "consented-managed-byod-missing-managed-apps-only-denied",
        "unmanaged-device-sandbox-iphone",
        "app-scoped-simulator-ios",
        "app-scoped-simulator-ipados",
        "unknown-enrollment-mode-fail-closed",
    ]
    for cid in absent_cases:
        report = V.evaluate_surface_case(CASE_BY_ID[cid])
        assert report.fleet_app_inventory_claimed is False, cid
        assert report.fleet_app_inventory_state == "unknown", cid
        assert report.installed_applications_complete is False, cid
        assert report.installed_applications is None, cid
        assert not (report.status == "complete" and report.installed_applications == []), cid

    # Contrast: genuine consented supervised empty InstalledApplicationList is
    # explicitly observed_empty_managed with uninstall_inferred=False.
    empty_managed = V.evaluate_surface_case(
        CASE_BY_ID["consented-managed-supervised-empty-app-list"]
    )
    assert empty_managed.status == "complete"
    assert empty_managed.fleet_app_inventory_state == "observed_empty_managed"
    assert empty_managed.installed_applications == ()
    assert empty_managed.installed_applications_complete is True
    assert empty_managed.uninstall_inferred is False


def test_unmanaged_limitations_and_attestation_not_inventory() -> None:
    unmanaged = V.evaluate_surface_case(CASE_BY_ID["unmanaged-device-sandbox-iphone"])
    assert unmanaged.unmanaged_limitations == V.UNMANAGED_LIMITATIONS
    assert unmanaged.app_scoped_context is not None
    assert unmanaged.app_scoped_context["device_check_token_present"] is True
    assert unmanaged.app_scoped_context["app_attest_present"] is True
    assert unmanaged.app_scoped_context["attestation_disposition"] == "not_inventory"
    assert unmanaged.attestation == "not_inventory"
    assert unmanaged.cross_app_inventory_supported is False


def test_byod_withholds_and_redacts_unexpected_hardware_identifiers() -> None:
    byod_case = CASE_BY_ID["consented-managed-byod-ipad-managed-apps-only"]
    dev_case = {
        **byod_case,
        "command": "DeviceInformation",
        "mdm_response": byod_case["device_info_response"],
    }
    report = V.evaluate_surface_case(dev_case)
    assert report.status == "partial"
    assert list(report.partial_reasons) == [
        "hardware_identifiers_withheld",
        "unexpected_hardware_identifiers",
    ]
    assert list(report.redacted_fields) == ["SerialNumber", "UDID"]
    assert "SerialNumber" not in report.device_information
    assert "UDID" not in report.device_information


def test_supervised_device_info_redacts_push_token_by_name_only() -> None:
    sup_case = CASE_BY_ID["consented-managed-supervised-iphone"]
    dev_case = {
        **sup_case,
        "command": "DeviceInformation",
        "mdm_response": sup_case["device_info_response"],
    }
    report = V.evaluate_surface_case(dev_case)
    assert report.status == "complete"
    assert list(report.redacted_fields) == ["PushToken"]
    assert "PushToken" not in report.device_information
    assert "EXAMPLE-PUSH-TOKEN-NEVER-RETAINED" not in json.dumps(
        dict(report.device_information)
    )
    assert "SerialNumber" in report.device_information
    assert "SerialNumber" not in report.catalog_projection["hardware_catalog"]


# ---------------------------------------------------------------------------
# 3. Management/report timing (UAD-E18-WP16-T01-ST01 / #1380)
# ---------------------------------------------------------------------------


def test_delayed_out_of_order_snapshot_keeps_older_evidence_and_marks_stale() -> None:
    """ST01 (#1380): Feed two synthetic managed snapshots with distinct observed and
    ingest times; assert older evidence stays attached to its snapshot and the
    delayed result is marked stale.
    """
    seq = FIXTURE["timing_sequences"]["out_of_order_delayed_sequence"]
    policy_cfg = FIXTURE["timing_sequences"]["default_policy"]
    ledger = V.AppleMobileSnapshotLedger(
        max_report_delay_seconds=policy_cfg["max_report_delay_seconds"],
        max_evidence_age_seconds=policy_cfg["max_evidence_age_seconds"],
    )

    records = []
    for snap in seq["snapshots"]:
        rec = ledger.ingest_managed_snapshot(
            snapshot_id=snap["snapshot_id"],
            tenant_id=seq["tenant_id"],
            device_id=seq["device_id"],
            platform=seq["platform"],
            device_class=seq["device_class"],
            command=snap["command"],
            enrollment_mode=snap["enrollment_mode"],
            observed_at=snap["observed_at"],
            ingested_at=snap["ingested_at"],
            evaluated_at=seq["evaluated_at"],
            mdm_response=snap["mdm_response"],
        )
        records.append(rec)

    snap_current, snap_delayed = records
    assert snap_current.timing_state == "fresh"
    assert snap_current.is_stale is False
    assert snap_current.delay_seconds == 120
    assert snap_current.observed_at == "2026-12-06T10:00:00Z"
    assert snap_current.ingested_at == "2026-12-06T10:02:00Z"

    # Delayed second snapshot carries older observed_at (09:00) arriving later (10:15).
    assert snap_delayed.timing_state == "stale"
    assert snap_delayed.is_stale is True
    assert snap_delayed.delay_seconds == 4500
    assert list(snap_delayed.stale_reasons) == [
        "delayed_management_report",
        "superseded_by_newer_observation",
    ]
    assert snap_delayed.observed_at == "2026-12-06T09:00:00Z"
    assert snap_delayed.ingested_at == "2026-12-06T10:15:00Z"

    # Older evidence stays attached to its own snapshot and does not overwrite newer snapshot.
    retained = ledger.snapshots_for_device(
        tenant_id=seq["tenant_id"], device_id=seq["device_id"]
    )
    assert len(retained) == 2
    assert {r.snapshot_id for r in retained} == {
        "snap-e18-wp16-st01-current-01",
        "snap-e18-wp16-st01-delayed-02",
    }
    assert retained[0].raw_sha256 != retained[1].raw_sha256
    assert {
        app["Identifier"]: app["Version"]
        for app in retained[0].installed_applications
    } == {"com.example.managed.mail": "3.4.1", "com.example.managed.vpn": "2.1.0"}
    assert {
        app["Identifier"]: app["Version"]
        for app in retained[1].installed_applications
    } == {"com.example.managed.mail": "3.3.0"}

    # Latest view stays on the newest observed_at snapshot, never overwritten by delayed arrival.
    latest = ledger.latest_snapshot(
        tenant_id=seq["tenant_id"],
        device_id=seq["device_id"],
        command="InstalledApplicationList",
    )
    assert latest is not None
    assert latest.snapshot_id == "snap-e18-wp16-st01-current-01"


def test_aged_and_delayed_device_info_snapshots_stay_distinct_and_stale() -> None:
    seq = FIXTURE["timing_sequences"]["aged_vs_delayed_sequence"]
    policy_cfg = FIXTURE["timing_sequences"]["default_policy"]
    ledger = V.AppleMobileSnapshotLedger(
        max_report_delay_seconds=policy_cfg["max_report_delay_seconds"],
        max_evidence_age_seconds=policy_cfg["max_evidence_age_seconds"],
    )

    records = [
        ledger.ingest_managed_snapshot(
            snapshot_id=snap["snapshot_id"],
            tenant_id=seq["tenant_id"],
            device_id=seq["device_id"],
            platform=seq["platform"],
            device_class=seq["device_class"],
            command=snap["command"],
            enrollment_mode=snap["enrollment_mode"],
            observed_at=snap["observed_at"],
            ingested_at=snap["ingested_at"],
            evaluated_at=seq["evaluated_at"],
            mdm_response=snap["mdm_response"],
        )
        for snap in seq["snapshots"]
    ]
    aged, delayed = records
    assert aged.is_stale is True
    assert list(aged.stale_reasons) == ["observed_age_exceeded"]
    assert aged.device_information["OSVersion"] == "25.4"

    assert delayed.is_stale is True
    assert list(delayed.stale_reasons) == ["delayed_management_report"]
    assert delayed.device_information["OSVersion"] == "26.0"

    # Cross-tenant isolation: tenant_a query sees zero snapshots from tenant_b.
    assert (
        ledger.snapshots_for_device(
            tenant_id=FIXTURE["identities"]["tenant_a"], device_id=seq["device_id"]
        )
        == ()
    )


def test_timing_boundary_thresholds_and_retry_idempotency() -> None:
    boundaries = FIXTURE["timing_sequences"]["boundary_thresholds"]
    policy_cfg = FIXTURE["timing_sequences"]["default_policy"]
    ledger = V.AppleMobileSnapshotLedger(
        max_report_delay_seconds=policy_cfg["max_report_delay_seconds"],
        max_evidence_age_seconds=policy_cfg["max_evidence_age_seconds"],
    )
    tenant_id = FIXTURE["identities"]["tenant_a"]
    device_id = FIXTURE["identities"]["iphone_supervised_id"]
    mdm_payload = copy.deepcopy(
        CASE_BY_ID["consented-managed-supervised-iphone"]["mdm_response"]
    )

    exact = boundaries["exact_fresh"]
    rec_exact = ledger.ingest_managed_snapshot(
        snapshot_id=exact["snapshot_id"],
        tenant_id=tenant_id,
        device_id=device_id,
        platform="ios",
        device_class="iPhone",
        command="InstalledApplicationList",
        enrollment_mode="supervised",
        observed_at=exact["observed_at"],
        ingested_at=exact["ingested_at"],
        evaluated_at=boundaries["evaluated_at"],
        mdm_response=mdm_payload,
    )
    assert rec_exact.is_stale is False
    assert rec_exact.timing_state == "fresh"

    # Re-ingesting the exact same snapshot is idempotent (no duplicate).
    rec_retry = ledger.ingest_managed_snapshot(
        snapshot_id=exact["snapshot_id"],
        tenant_id=tenant_id,
        device_id=device_id,
        platform="ios",
        device_class="iPhone",
        command="InstalledApplicationList",
        enrollment_mode="supervised",
        observed_at=exact["observed_at"],
        ingested_at=exact["ingested_at"],
        evaluated_at=boundaries["evaluated_at"],
        mdm_response=mdm_payload,
    )
    assert rec_retry == rec_exact
    assert len(ledger.snapshots_for_device(tenant_id=tenant_id, device_id=device_id)) == 1

    # Re-evaluating the same snapshot 1 second later marks it stale without mutating ledger.
    later = ledger.evaluate_snapshot_at(
        exact["snapshot_id"], evaluated_at="2026-12-06T12:00:01Z"
    )
    assert later.is_stale is True
    assert "observed_age_exceeded" in later.stale_reasons
    assert later.installed_applications == rec_exact.installed_applications

    # One second over age and one second over delay both mark stale.
    for key in ("one_second_over_age", "one_second_over_delay"):
        b = boundaries[key]
        rec = ledger.ingest_managed_snapshot(
            snapshot_id=b["snapshot_id"],
            tenant_id=tenant_id,
            device_id=device_id,
            platform="ios",
            device_class="iPhone",
            command="InstalledApplicationList",
            enrollment_mode="supervised",
            observed_at=b["observed_at"],
            ingested_at=b["ingested_at"],
            evaluated_at=boundaries["evaluated_at"],
            mdm_response=mdm_payload,
        )
        assert rec.is_stale is True, key
        assert rec.timing_state == "stale", key
        assert b["expected_reason"] in rec.stale_reasons, key


# ---------------------------------------------------------------------------
# 4. Negative controls, execution grades, and unsupported input recording
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "item",
    FIXTURE["unsupported_inputs"],
    ids=[u["id"] for u in FIXTURE["unsupported_inputs"]],
)
def test_unsupported_inputs_are_explicitly_recorded(item: dict[str, Any]) -> None:
    ledger = V.AppleMobileSnapshotLedger()
    rec = ledger.record_unsupported(
        item["id"],
        item["kind"],
        item["value"],
        platform=item.get("platform"),
    )
    assert rec.status == item["expected_status"] == "unsupported"
    assert rec.reason == item["expected_reason"]
    assert rec.zero_device_control_commands is True
    assert rec.passive_discovery_only is True
    assert ledger.unsupported_inputs == [rec]


def test_execution_grade_and_passive_command_guards_fail_closed() -> None:
    for forbidden in ("live-device", "production-mdm", "unapproved-runner", "approved-native"):
        with pytest.raises(V.UnsupportedExecutionGradeError):
            V.validate_execution_grade(forbidden)

    with pytest.raises(V.UnsupportedExecutionGradeError):
        V.validate_execution_grade("approved-isolated-runner")

    assert (
        V.validate_execution_grade(
            "approved-isolated-runner", runner_approval_id="ISOLATED-LAB-SYNTH-01"
        )
        == "approved-isolated-runner"
    )

    bad_case = copy.deepcopy(CASE_BY_ID["consented-managed-supervised-iphone"])
    bad_case["command"] = "EraseDevice"
    with pytest.raises(V.PassiveModeViolationError):
        V.evaluate_surface_case(bad_case)

    bad_compute = copy.deepcopy(CASE_BY_ID["consented-managed-supervised-iphone"])
    bad_compute["command"] = "compute_start"
    with pytest.raises(V.PassiveModeViolationError):
        V.evaluate_surface_case(bad_compute)


def test_negative_timestamp_skew_and_non_utc_timestamps_rejected() -> None:
    ledger = V.AppleMobileSnapshotLedger()
    tenant_id = FIXTURE["identities"]["tenant_a"]
    device_id = FIXTURE["identities"]["iphone_supervised_id"]
    mdm_payload = copy.deepcopy(
        CASE_BY_ID["consented-managed-supervised-iphone"]["mdm_response"]
    )

    with pytest.raises(V.AppleMobileContractError, match="negative_timestamp_skew"):
        ledger.ingest_managed_snapshot(
            snapshot_id="snap-skew",
            tenant_id=tenant_id,
            device_id=device_id,
            platform="ios",
            device_class="iPhone",
            command="InstalledApplicationList",
            enrollment_mode="supervised",
            observed_at="2026-12-06T10:05:00Z",
            ingested_at="2026-12-06T10:00:00Z",
            evaluated_at="2026-12-06T10:10:00Z",
            mdm_response=mdm_payload,
        )

    with pytest.raises(V.AppleMobileContractError, match="UTC timestamp ending in Z"):
        ledger.ingest_managed_snapshot(
            snapshot_id="snap-non-utc",
            tenant_id=tenant_id,
            device_id=device_id,
            platform="ios",
            device_class="iPhone",
            command="InstalledApplicationList",
            enrollment_mode="supervised",
            observed_at="2026-12-06T10:00:00+00:00",
            ingested_at="2026-12-06T10:01:00Z",
            evaluated_at="2026-12-06T10:02:00Z",
            mdm_response=mdm_payload,
        )


def test_fixture_hygiene_rejects_non_synthetic_and_missing_labels() -> None:
    non_synthetic = copy.deepcopy(FIXTURE)
    non_synthetic["synthetic"] = False
    assert "fixture.synthetic must be true" in V.verify_fixture_hygiene(non_synthetic)

    upgraded_matrix = copy.deepcopy(FIXTURE)
    upgraded_matrix["platform_matrix_status"] = "verified"
    assert "fixture.platform_matrix_status must stay not-yet-verified" in V.verify_fixture_hygiene(
        upgraded_matrix
    )

    missing_label = copy.deepcopy(FIXTURE)
    missing_label["surface_cases"] = [
        c
        for c in missing_label["surface_cases"]
        if c["expected"]["coverage_label"] != "disabled_management_route"
    ]
    assert any(
        "missing required coverage labels" in err
        for err in V.verify_fixture_hygiene(missing_label)
    )
