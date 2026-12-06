"""Tests for the UAD platform abstraction contract (Python 3.12+, stdlib only).

Run from the repo root with::

    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_platform/
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from uad_platform.platform_abstraction import (
    CONTRACT_VERSION_STR,
    EscalationRefusedError,
    Platform,
    PlatformErrorCode,
    PlatformWriteRefusedError,
    PrivilegeGuard,
    PrivilegeSnapshot,
    ShellFallbackRefusedError,
    SyntheticServiceAdapter,
    apply,
    detect_platform,
    normalize_platform_error,
)

ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = ROOT / "tests/fixtures/planning/e03/platform.json"


def test_platform_abstraction_contract_header() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["contract_version"] == CONTRACT_VERSION_STR
    assert fixture["package"] == "uad_platform"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True


def test_platform_abstraction_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        result = apply(case["input"])

        assert result["disposition"] == expected["disposition"], case_id
        assert result["reason"] == expected["reason"], case_id
        if expected["disposition"] == "refused":
            continue

        record = result["record"]
        assert record["collection"] == "user_data", case_id
        assert record["contract_version"] == CONTRACT_VERSION_STR, case_id

        if "platform" in expected:
            identity = record["platform_identity"]
            assert identity["platform"] == expected["platform"], case_id
        if "available" in expected:
            identity = record["platform_identity"]
            assert identity["available"] is expected["available"], case_id
        if "unavailable_reason" in expected:
            identity = record["platform_identity"]
            assert identity["unavailable_reason"] == expected["unavailable_reason"], case_id
        if "error_code" in expected:
            query = record["service_query"]
            assert query["error_code"] == expected["error_code"], case_id
            assert query["elevated_attempted"] is False, case_id
        if "query_ok" in expected:
            query = record["service_query"]
            assert query["query_ok"] is expected["query_ok"], case_id
        if "exists" in expected:
            query = record["service_query"]
            assert query["exists"] is expected["exists"], case_id
        if "running" in expected:
            query = record["service_query"]
            assert query["running"] is expected["running"], case_id
        if "refusals" in expected:
            invariant = record["read_only_invariant"]
            assert invariant["refusals"] == expected["refusals"], case_id
            caps = invariant["capabilities"]
            assert caps["read_only"] is True, case_id
            assert caps["side_effects"] is False, case_id
            assert not any(
                caps[key]
                for key in ("supports_start", "supports_stop", "supports_restart", "supports_elevation")
            ), case_id
        if "privilege_changed" in expected:
            check = record["privilege_check"]
            assert check["changed"] is expected["privilege_changed"], case_id
            assert check["violations"] == [], case_id


def test_detect_platform_explicit_mobile_and_unavailable() -> None:
    android = detect_platform(system="Android", machine="arm64", injected=True)
    assert android.platform is Platform.MOBILE
    assert android.available is False

    ios = detect_platform(system="iOS", machine="iPhone17,2", injected=True)
    assert ios.platform is Platform.MOBILE

    missing = detect_platform(system="", machine="", injected=True)
    assert missing.platform is Platform.UNAVAILABLE
    assert missing.unavailable_reason == "system-query-unavailable"

    unknown = detect_platform(system="Haiku", machine="x86_64", injected=True)
    assert unknown.platform is Platform.UNAVAILABLE
    assert unknown.unavailable_reason == "unrecognized-system:haiku"


def test_error_normalization_maps_permission_and_dependency() -> None:
    linux_perm = normalize_platform_error(
        PermissionError(13, "Permission denied"), Platform.LINUX
    )
    assert linux_perm.error_code is PlatformErrorCode.PERMISSION_DENIED
    assert linux_perm.elevated_attempted is False

    win_perm = normalize_platform_error(
        ("permission", 5, "Access denied"), Platform.WINDOWS
    )
    assert win_perm.error_code is PlatformErrorCode.PERMISSION_DENIED

    mac_perm = normalize_platform_error(
        PermissionError(13, "Operation not permitted"), Platform.MACOS
    )
    assert mac_perm.error_code is PlatformErrorCode.PERMISSION_DENIED

    dep_module = normalize_platform_error(
        ModuleNotFoundError("No module named 'systemd'"), Platform.LINUX
    )
    assert dep_module.error_code is PlatformErrorCode.DEPENDENCY_MISSING

    dep_dll = normalize_platform_error(
        ("dependency", 126, "The specified module could not be found"), Platform.WINDOWS
    )
    assert dep_dll.error_code is PlatformErrorCode.DEPENDENCY_MISSING


def test_read_only_adapters_refuse_writes_and_elevation() -> None:
    adapter = SyntheticServiceAdapter(
        platform=Platform.LINUX, known_services={"sshd": True}
    )
    with pytest.raises(PlatformWriteRefusedError) as start_info:
        adapter.start_service("sshd")
    assert start_info.value.code == "SERVICE_START_FORBIDDEN"

    with pytest.raises(PlatformWriteRefusedError) as stop_info:
        adapter.stop_service("sshd")
    assert stop_info.value.code == "SERVICE_STOP_FORBIDDEN"

    with pytest.raises(PlatformWriteRefusedError) as restart_info:
        adapter.restart_service("sshd")
    assert restart_info.value.code == "SERVICE_RESTART_FORBIDDEN"

    with pytest.raises(EscalationRefusedError) as elevation_info:
        adapter.request_elevation()
    assert elevation_info.value.code == "ELEVATION_FORBIDDEN"

    with pytest.raises(ShellFallbackRefusedError) as shell_info:
        adapter.execute_shell("whoami")
    assert shell_info.value.code == "SHELL_FALLBACK_FORBIDDEN"

    capabilities = adapter.capabilities()
    assert capabilities.read_only is True
    assert capabilities.side_effects is False
    assert not capabilities.supports_start
    assert not capabilities.supports_stop
    assert not capabilities.supports_restart
    assert not capabilities.supports_elevation


def test_privilege_guard_detects_changes() -> None:
    before = PrivilegeSnapshot(platform=Platform.LINUX, effective_uid=1000)
    unchanged = PrivilegeGuard.check_no_change(before, before)
    assert unchanged.changed is False
    assert unchanged.violations == ()

    after = PrivilegeSnapshot(platform=Platform.LINUX, effective_uid=0, elevated=True)
    changed = PrivilegeGuard.check_no_change(before, after)
    assert changed.changed is True
    assert "effective_uid_changed" in changed.violations
    assert "elevation_state_changed" in changed.violations


def test_platform_identity_records_refuse_catalog_collections() -> None:
    result = apply(
        {
            "target_collection": "hardware_catalog",
            "operation": "detect_platform",
            "system": "Linux",
            "machine": "x86_64",
        }
    )
    assert result["disposition"] == "refused"
    assert result["reason"] == "forbidden_target_collection"

    unknown = apply({"target_collection": "user_data", "operation": "no_such_op"})
    assert unknown["disposition"] == "refused"
    assert unknown["reason"] == "unknown_operation"
