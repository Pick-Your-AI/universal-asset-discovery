"""Offline contract tests for UAD-E18-WP12-T01 (#1354) and ST01 (#1376).

Verifies Windows authorized local inventory read surfaces (WMI/CIM, Registry
Uninstall views, WinGet/AppX snapshots, SCM service queries) under synthetic
supported, partial, missing-service, access-denied, dependency-missing,
malformed, and unsupported replies, plus ST01 standard-user permission baselines
and Windows case/Unicode path + architecture installation distinction.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = ROOT / "tests" / "contracts" / "e18_wp12_verify_windows_read_surfaces_sta.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "sources" / "e18-wp12-windows-read-surfaces.json"


def _load_verifier() -> Any:
    mod_name = "e18_wp12_verify_windows_read_surfaces_sta"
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


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any offline test path touches sockets or subprocesses."""
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline test attempted forbidden call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", _deny("socket.socket.connect"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Fixture hygiene and repository boundary invariants
# ---------------------------------------------------------------------------


def test_fixture_hygiene_and_repo_boundary_invariants() -> None:
    assert VERIFIER_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP12-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP12"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP12-T01-ST01"
    assert FIXTURE["issue"] == 1354
    assert FIXTURE["parent_issue"] == 1333
    assert FIXTURE["subtask_issue"] == 1376
    assert V.verify_fixture_hygiene(FIXTURE) == []


# ---------------------------------------------------------------------------
# 2. Windows read surfaces: supported, partial, missing-service, denied, unsupported
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["surface_cases"],
    ids=[c["case_id"] for c in FIXTURE["surface_cases"]],
)
def test_windows_read_surface_cases(
    case: dict[str, Any], _block_network_and_subprocesses: list[str]
) -> None:
    adapter = V.WindowsReadSurfaceAdapter(privilege_mode="standard_user")
    ev = adapter.evaluate_case(case)
    exp = case["expected"]

    assert ev.classification.value == exp["classification"]
    assert ev.error_code == exp["error_code"]
    assert ev.capability_state == exp["capability_state"]
    assert ev.elevated_attempted is exp["elevated_attempted"] is False
    assert ev.privilege_changed is False
    assert ev.collection == exp["collection"] == "user_data"
    assert ev.quality_state == exp["quality_state"]

    if ev.classification in (
        V.SurfaceClassification.ACCESS_DENIED,
        V.SurfaceClassification.MISSING_SERVICE,
        V.SurfaceClassification.DEPENDENCY_MISSING,
        V.SurfaceClassification.UNSUPPORTED,
        V.SurfaceClassification.MALFORMED_REPLY,
    ):
        assert ev.typed_value["state"] == "unknown"
        assert ev.typed_value["value"] is None

    assert _block_network_and_subprocesses == []


def test_surface_classifications_are_all_distinct() -> None:
    adapter = V.WindowsReadSurfaceAdapter()
    by_id = {c["case_id"]: adapter.evaluate_case(c) for c in FIXTURE["surface_cases"]}

    distinct = {
        by_id["win-wmi-os-supported-x64"].classification,
        by_id["win-scm-missing-service-winerror-1060"].classification,
        by_id["win-wmi-access-denied-standard-user"].classification,
        by_id["win-dependency-missing-dll-126"].classification,
        by_id["win-unsupported-non-windows-os"].classification,
        by_id["win-malformed-reply-frame"].classification,
    }
    assert len(distinct) == 6
    assert by_id["win-wmi-partial-missing-fields"].missing_fields == (
        "IdentifyingNumber",
        "Version",
    )


@pytest.mark.parametrize(
    ("surface_name", "os_name"),
    [
        ("powershell_exec", "Windows"),
        ("cmd_shell", "Windows"),
        ("remote_dcom_wmi", "Windows"),
        ("kernel_driver_probe", "Windows"),
        ("unknown_surface", "Windows"),
        ("wmi_cim", "Android"),
        ("wmi_cim", "Darwin"),
        ("wmi_cim", "FreeBSD"),
        ("wmi_cim", ""),
    ],
)
def test_unsupported_surfaces_and_platforms_fail_closed(
    surface_name: str, os_name: str
) -> None:
    adapter = V.WindowsReadSurfaceAdapter()
    ev = adapter.evaluate_case(
        {
            "case_id": f"unsupported-{surface_name}-{os_name or 'empty'}",
            "platform_system": os_name,
            "platform_machine": "AMD64",
            "surface": surface_name,
            "target": "synthetic-target",
            "reply": {"status": "ok", "data": {"x": 1}},
        }
    )
    assert ev.classification == V.SurfaceClassification.UNSUPPORTED
    assert ev.error_code == "unsupported"
    assert ev.capability_state == "unknown"
    assert ev.typed_value["value"] is None
    assert ev.elevated_attempted is False


def test_passive_only_and_no_escalation_refusals() -> None:
    with pytest.raises(V.EscalationRefusedError):
        V.WindowsReadSurfaceAdapter(privilege_mode="admin")

    adapter = V.WindowsReadSurfaceAdapter(known_services={"winmgmt": False})

    for svc_op in ("start_service", "stop_service", "restart_service"):
        with pytest.raises(V.PlatformWriteRefusedError):
            adapter.invoke_forbidden_operation(svc_op, "winmgmt")

    with pytest.raises(V.EscalationRefusedError):
        adapter.invoke_forbidden_operation("request_elevation")

    with pytest.raises(V.ShellFallbackRefusedError):
        adapter.invoke_forbidden_operation("execute_shell", "wmic.exe os get caption")

    for passive_op in (
        "registry_write",
        "wmi_method_exec",
        "winget_install",
        "run_benchmark",
        "start_workload",
    ):
        with pytest.raises(V.WindowsPassiveModeViolationError):
            adapter.invoke_forbidden_operation(passive_op)


# ---------------------------------------------------------------------------
# 3. Windows case/Unicode paths & architecture distinction
# ---------------------------------------------------------------------------


def test_windows_case_unicode_and_architecture_distinguish_installations() -> None:
    records = FIXTURE["installation_distinction_cases"]
    summary = V.deduplicate_installations(records)

    assert summary["distinct_count"] == len(records) == 10
    assert summary["duplicate_record_ids"] == []

    by_id = {inst.record_id: inst for inst in summary["installations"]}

    # Case-different paths stay distinct and emit non-collapsing diagnostic warning.
    assert (
        by_id["inst-case-upper"].installation_key
        != by_id["inst-case-lower"].installation_key
    )
    assert by_id["inst-case-upper"].install_path_exact != by_id["inst-case-lower"].install_path_exact
    assert any(
        set(w["distinct_record_ids"]) == {"inst-case-upper", "inst-case-lower"}
        for w in summary["case_collision_warnings"]
    )

    # Unicode NFC vs NFD vs ASCII vs Eszett vs CJK stay distinct with verbatim path.
    unicode_keys = {
        by_id["inst-unicode-nfc"].installation_key,
        by_id["inst-unicode-nfd"].installation_key,
        by_id["inst-unicode-ascii"].installation_key,
        by_id["inst-unicode-eszett"].installation_key,
        by_id["inst-unicode-cjk"].installation_key,
    }
    assert len(unicode_keys) == 5
    assert by_id["inst-unicode-nfc"].install_path_unicode_form == "NFC"
    assert by_id["inst-unicode-nfd"].install_path_unicode_form == "NFD"
    assert by_id["inst-unicode-ascii"].install_path_unicode_form == "ascii"
    assert any(
        set(w["distinct_record_ids"]) == {"inst-unicode-nfc", "inst-unicode-nfd"}
        for w in summary["unicode_equivalent_warnings"]
    )

    # Architecture & registry view distinctions: x86_64, x86_32 (Win32), arm64, arm64ec, unknown.
    assert by_id["inst-case-upper"].canonical_architecture == "x86_64"
    assert by_id["inst-arch-wow64-x86"].canonical_architecture == "x86_32"
    assert by_id["inst-arch-wow64-x86"].raw_architecture == "Win32"
    assert by_id["inst-arch-arm64-native"].canonical_architecture == "arm64"
    assert by_id["inst-arch-arm64ec"].canonical_architecture == "arm64"
    assert by_id["inst-arch-arm64ec"].abi_notes == ("windows_arm_emulation_compatible",)
    assert by_id["inst-arch-arm64-native"].installation_key != by_id["inst-arch-arm64ec"].installation_key
    assert by_id["inst-unicode-cjk"].canonical_architecture == "unknown"


def test_installation_deduplication_is_idempotent_and_tenant_isolated() -> None:
    base = copy.deepcopy(FIXTURE["installation_distinction_cases"][0])
    dup = copy.deepcopy(base)
    other_tenant = copy.deepcopy(base)
    other_tenant["record_id"] = "inst-case-upper-tenant-b"
    other_tenant["tenant_id"] = FIXTURE["identities"]["tenant_b"]

    summary = V.deduplicate_installations([base, dup, other_tenant])
    assert summary["distinct_count"] == 2
    assert summary["duplicate_record_ids"] == [base["record_id"]]


# ---------------------------------------------------------------------------
# 4. ST01 (#1376): Standard-user permission baselines & native VM receipt gating
# ---------------------------------------------------------------------------


def test_st01_standard_user_baselines_x64_and_arm64_without_credentials() -> None:
    baselines = [V.record_permission_baseline(b) for b in FIXTURE["baselines"]]
    assert len(baselines) == 2

    for spec, result in zip(FIXTURE["baselines"], baselines, strict=True):
        assert result["privilege_mode"] == "standard_user"
        assert result["elevated"] is False
        assert result["credentials_present"] is False
        assert result["evidence_grade"] == "offline-synthetic"
        assert result["tier"] == "F0"
        assert result["actual_environment"] == "offline"
        assert result["collection"] == "user_data"
        assert result["os_build"] == spec["os_build"]
        assert result["host_architecture"] == spec["host_architecture"]
        assert result["enabled_read_surfaces"] == spec["expected_enabled_surfaces"]
        assert [d["surface"] for d in result["denied_read_surfaces"]] == spec["expected_denied_surfaces"]
        assert all(d["state"] == "unknown" and d["elevated_attempted"] is False for d in result["denied_read_surfaces"])
        assert [m["surface"] for m in result["missing_service_surfaces"]] == spec["expected_missing_services"]
        assert V.scan_for_credentials(result) == []

    # Without an approved Windows test VM, native comparison stays explicitly not_run.
    for baseline in baselines:
        comp = V.compare_to_native_receipt(baseline, None)
        assert comp["comparison_status"] == "not_run"
        assert comp["reason"] == "no_approved_windows_test_vm"
        assert comp["next_action"]


def test_st01_rejects_credentials_and_unapproved_or_emulator_native_receipts() -> None:
    poisoned = copy.deepcopy(FIXTURE["baselines"][0])
    poisoned["account_secret_token"] = "synthetic-should-still-fail-key-check"
    with pytest.raises(V.CredentialLeakForbiddenError):
        V.record_permission_baseline(poisoned)

    baseline = V.record_permission_baseline(FIXTURE["baselines"][0])

    # Emulator/offline receipt claiming approved-native must fail closed.
    fake_native = {
        "id": "ST01-fake-native",
        "owner": "WINDOWS_ENGINEER",
        "tier": "F3",
        "evidence_grade": "approved-native",
        "actual_environment": "emulator",
        "failure_disposition": "block-release",
        "evidence_age_days": 0,
        "coverage": "complete",
        "status": "pass",
        "approved_vm_id": "vm-example-01",
    }
    with pytest.raises(V.NativeReceiptValidationError) as exc_info:
        V.compare_to_native_receipt(baseline, fake_native)
    assert exc_info.value.code == "emulator_labeled_native"

    # Approved-native receipt without approved_vm_id must fail closed.
    no_vm_receipt = copy.deepcopy(fake_native)
    no_vm_receipt["actual_environment"] = "approved-native-host"
    no_vm_receipt["approved_vm_id"] = ""
    with pytest.raises(V.NativeReceiptValidationError) as exc_info2:
        V.compare_to_native_receipt(baseline, no_vm_receipt)
    assert exc_info2.value.code == "unapproved_vm_receipt"

    # Stale F3 receipt (>30 days) must fail closed.
    stale_receipt = copy.deepcopy(no_vm_receipt)
    stale_receipt["approved_vm_id"] = "vm-approved-win11-x64"
    stale_receipt["evidence_age_days"] = 31
    with pytest.raises(V.NativeReceiptValidationError) as exc_info3:
        V.compare_to_native_receipt(baseline, stale_receipt)
    assert exc_info3.value.code == "stale_or_invalid_evidence"

    # Valid matching F3 receipt succeeds; mismatched build is flagged explicitly.
    valid_receipt = copy.deepcopy(stale_receipt)
    valid_receipt["evidence_age_days"] = 1
    valid_receipt["os_build"] = baseline["os_build"]
    valid_receipt["host_architecture"] = baseline["host_architecture"]
    valid_receipt["privilege_mode"] = "standard_user"
    valid_receipt["enabled_read_surfaces"] = list(baseline["enabled_read_surfaces"])
    matched = V.compare_to_native_receipt(baseline, valid_receipt)
    assert matched["comparison_status"] == "matched"
    assert matched["mismatches"] == []

    drifted_receipt = copy.deepcopy(valid_receipt)
    drifted_receipt["os_build"] = "22631.4000"
    mismatched = V.compare_to_native_receipt(baseline, drifted_receipt)
    assert mismatched["comparison_status"] == "mismatch"
    assert "os_build:26100.2605!=22631.4000" in mismatched["mismatches"]


# ---------------------------------------------------------------------------
# 5. Three-collection separation & v2 observation envelope integration
# ---------------------------------------------------------------------------


def test_user_data_v2_envelopes_and_catalog_boundaries() -> None:
    adapter = V.WindowsReadSurfaceAdapter()
    source_id = FIXTURE["identities"]["source_windows_native"]
    ingested_at = FIXTURE["synthetic_clock_utc"]

    envelopes = []
    for case in FIXTURE["surface_cases"]:
        ev = adapter.evaluate_case(case)
        env = V.emit_user_data_envelope(
            tenant_id=case["tenant_id"],
            device_id=case["device_id"],
            source_id=source_id,
            source_record_id=f"{case['case_id']}:{case['target']}",
            observed_at=case["observed_at"],
            ingested_at=ingested_at,
            consent_event_id=case["consent_event_id"],
            raw_value=case["reply"],
            normalized_value={
                "surface": ev.surface,
                "target": ev.target,
                "classification": ev.classification.value,
                "capability_state": ev.capability_state,
                "typed_value": ev.typed_value,
                "elevated_attempted": ev.elevated_attempted,
            },
            payload_schema=V.PAYLOAD_SCHEMA_SURFACE,
            quality_state=ev.quality_state,
            quality_reasons=[ev.error_code] if ev.error_code else [],
        )
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["consent"]["purpose"] == "passive_discovery"
        envelopes.append(env)

    # Missing observed_at preserves null and sets clock.quality == "missing".
    partial_env = envelopes[1]
    assert partial_env["observed_at"] is None
    assert partial_env["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}

    # Deduplication & conflict detection via observation_envelope.ingest_batch.
    dup_env = copy.deepcopy(envelopes[0])
    dup_env["observation_id"] = "99999999-1354-4000-8000-000000000099"
    batch = V.V2_ENVELOPE.ingest_batch([envelopes[0], dup_env, envelopes[2]])
    assert len(batch["accepted"]) == 2
    assert batch["duplicates"] == [dup_env["observation_id"]]
    assert batch["rejected"] == []

    # Shared catalog projections strip unit/user/serial fields and reject leakage.
    install = V.normalize_windows_installation(FIXTURE["installation_distinction_cases"][4])
    sw_entry = V.project_software_catalog_entry(install)
    assert sw_entry["target_schema"] == "software_catalog"
    assert sw_entry["architecture"] == "arm64"
    assert sw_entry["abi_notes"] == ["windows_arm_emulation_compatible"]
    assert "install_path" not in sw_entry
    assert "device_id" not in sw_entry

    hw_entry = V.project_hardware_catalog_entry(
        FIXTURE["baselines"][1]["surface_probes"][1]["reply"]["data"],
        host_architecture="ARM64",
    )
    assert hw_entry["target_schema"] == "hardware_catalog"
    assert hw_entry["architecture"] == "arm64"

    with pytest.raises(V.CatalogBoundaryViolationError):
        V._assert_catalog_safe({"device_id": "33333333-1354-4000-8000-000000000010"}, "software_catalog")
    with pytest.raises(V.CatalogBoundaryViolationError):
        V._assert_catalog_safe({"install_path": "C:\\Users\\synthetic\\app.exe"}, "software_catalog")
    with pytest.raises(V.CatalogBoundaryViolationError):
        V._assert_catalog_safe({"bios_serial": "SYNTHETIC-SERIAL"}, "hardware_catalog")


def test_verify_all_end_to_end() -> None:
    summary = V.verify_all(FIXTURE_PATH)
    assert summary["surface_count"] == len(FIXTURE["surface_cases"])
    assert summary["distinct_installations"] == len(FIXTURE["installation_distinction_cases"])
    assert summary["baseline_count"] == 2
    assert summary["native_comparisons"] == ["not_run", "not_run"]
    assert summary["fixture_digest"].startswith("sha256:")
