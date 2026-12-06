"""Unit tests for collectors/android/platform/capability_registry.py.

Matrix tests over target SDK changes, denied permissions and platform
exceptions, per UAD-E11-WP02-T01: every field reports available, restricted
or unsupported with API-level evidence; app-scoped enrollment UUID replaces
restricted serial/IMEI; unit serials stay out of shared catalogs; passive-only
control capabilities are always refused.
"""
from __future__ import annotations

from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "collectors" / "android" / "platform"))

from capability_registry import (  # noqa: E402
    CAPABILITY_IDS,
    PINNED_PLATFORM,
    QUERY_ALL_PACKAGES,
    READ_PRIVILEGED_PHONE_STATE,
    REFERENCE_URLS,
    VALID_STATUSES,
    catalog_admission,
    is_passive_control,
    is_restricted_identifier,
    resolve_all,
    resolve_capability,
)


def test_pinned_platform_reference() -> None:
    assert PINNED_PLATFORM == {"platform_version": "Android 15", "api_level": 35}
    assert REFERENCE_URLS["package_visibility"].startswith("https://developer.android.com/")


@pytest.mark.parametrize("api_level", [29, 30, 33, 35])
def test_package_visibility_queries_available_across_api_levels(api_level: int) -> None:
    result = resolve_capability(
        "package_visibility_queries", api_level=api_level, target_sdk=api_level
    )
    assert result["status"] == "available"
    expected_reason = "legacy_full_visibility" if api_level < 30 else "queries_declaration"
    assert result["evidence"]["reason_code"] == expected_reason
    assert result["evidence"]["api_level"] == api_level
    assert result["inferred"] is False


def test_query_all_packages_matrix() -> None:
    # Below API 30 the mechanism does not exist.
    unsupported = resolve_capability(
        "package_visibility_query_all", api_level=29, target_sdk=29
    )
    assert unsupported["status"] == "unsupported"
    assert unsupported["evidence"]["reason_code"] == "api_not_available"

    # Granted + approved enterprise enrollment -> available.
    enterprise = resolve_capability(
        "package_visibility_query_all",
        api_level=30,
        target_sdk=30,
        permissions={QUERY_ALL_PACKAGES},
        enrollment="device_owner",
    )
    assert enterprise["status"] == "available"
    assert enterprise["evidence"]["reason_code"] == "enterprise_exception"

    # Granted but unmanaged -> restricted by Play policy.
    unmanaged = resolve_capability(
        "package_visibility_query_all",
        api_level=35,
        target_sdk=35,
        permissions={QUERY_ALL_PACKAGES},
        enrollment="none",
    )
    assert unmanaged["status"] == "restricted"
    assert unmanaged["evidence"]["reason_code"] == "play_policy_requires_management"

    # Denied permission, even as device owner -> restricted.
    denied = resolve_capability(
        "package_visibility_query_all",
        api_level=35,
        target_sdk=35,
        permissions=set(),
        enrollment="device_owner",
    )
    assert denied["status"] == "restricted"
    assert denied["evidence"]["reason_code"] == "permission_denied"


def test_build_fields_available_without_permission() -> None:
    for capability_id in (
        "build.MODEL",
        "build.MANUFACTURER",
        "build.FINGERPRINT",
        "build.VERSION.RELEASE",
        "build.VERSION.SDK_INT",
    ):
        result = resolve_capability(capability_id, api_level=35, target_sdk=35)
        assert result["status"] == "available"
        assert result["evidence"]["reason_code"] == "build_field_public"


def test_build_supported_abis_respects_introduction_api() -> None:
    unavailable = resolve_capability("build.SUPPORTED_ABIS", api_level=20, target_sdk=20)
    assert unavailable["status"] == "unsupported"
    assert unavailable["evidence"]["reason_code"] == "api_not_available"
    available = resolve_capability("build.SUPPORTED_ABIS", api_level=21, target_sdk=21)
    assert available["status"] == "available"


@pytest.mark.parametrize(
    ("target_sdk", "permissions", "enrollment", "expected"),
    [
        (25, set(), "none", "available"),  # pre-deprecation target SDK
        (26, set(), "none", "restricted"),  # denied -> restricted, never fabricated
        (
            26,
            {READ_PRIVILEGED_PHONE_STATE},
            "none",
            "available",
        ),  # privileged permission
        (30, set(), "device_owner", "available"),  # DO exception from API 29
        (30, set(), "profile_owner", "available"),  # PO exception from API 29
        (35, set(), "none", "restricted"),
    ],
)
def test_build_serial_target_sdk_matrix(
    target_sdk: int, permissions: set[str], enrollment: str, expected: str
) -> None:
    result = resolve_capability(
        "build_serial",
        api_level=35,
        target_sdk=target_sdk,
        permissions=permissions,
        enrollment=enrollment,
    )
    assert result["status"] == expected
    if expected == "restricted":
        assert result["evidence"]["reason_code"] == "os_permission_limited"


def test_imei_requires_privileged_access() -> None:
    denied = resolve_capability("imei", api_level=35, target_sdk=35)
    assert denied["status"] == "restricted"
    assert denied["evidence"]["reason_code"] == "os_permission_limited"
    granted = resolve_capability(
        "imei", api_level=35, target_sdk=35, permissions={READ_PRIVILEGED_PHONE_STATE}
    )
    assert granted["status"] == "available"


def test_app_scoped_identifiers_replace_restricted_serials() -> None:
    android_id = resolve_capability("android_id", api_level=35, target_sdk=35)
    assert android_id["status"] == "available"
    assert android_id["evidence"]["reason_code"] == "app_scoped"

    enrollment_uuid = resolve_capability("enrollment_uuid", api_level=35, target_sdk=35)
    assert enrollment_uuid["status"] == "available"
    assert (
        enrollment_uuid["evidence"]["reason_code"]
        == "collector_generated_app_scoped_uuid"
    )

    assert is_restricted_identifier("build_serial")
    assert is_restricted_identifier("imei")
    assert not is_restricted_identifier("enrollment_uuid")


def test_mac_address_is_restricted() -> None:
    result = resolve_capability("mac_address", api_level=35, target_sdk=35)
    assert result["status"] == "restricted"
    assert result["evidence"]["reason_code"] == "os_permission_limited"


def test_unit_serials_never_admitted_to_shared_catalogs() -> None:
    for capability_id in ("build_serial", "imei", "mac_address", "android_id", "enrollment_uuid"):
        assert catalog_admission(capability_id) == "user_data_only", capability_id
    assert catalog_admission("build.MODEL") == "catalog_safe"
    assert catalog_admission("package_visibility_queries") == "catalog_safe"


def test_passive_only_controls_are_always_refused() -> None:
    for capability_id in ("device_control", "workload_start", "config_write"):
        assert is_passive_control(capability_id)
        result = resolve_capability(capability_id, api_level=35, target_sdk=35)
        assert result["status"] == "unsupported"
        assert result["evidence"]["reason_code"] == "passive_phase1_violation"


def test_unknown_capability_is_explicit_structured_refusal() -> None:
    result = resolve_capability("ios_installed_apps", api_level=35, target_sdk=35)
    assert result["status"] == "unsupported"
    assert result["inferred"] is False
    assert result["evidence"]["reason_code"] == "unknown_capability"


def test_invalid_platform_input_raises() -> None:
    with pytest.raises(ValueError):
        resolve_capability("build.MODEL", api_level=0, target_sdk=35)
    with pytest.raises(ValueError):
        resolve_capability("build.MODEL", api_level=35, target_sdk="34")


def test_full_registry_matrix_resolves_without_platform_exceptions() -> None:
    contexts = [
        {"api_level": 29, "target_sdk": 25, "permissions": set(), "enrollment": "none"},
        {
            "api_level": 30,
            "target_sdk": 30,
            "permissions": {QUERY_ALL_PACKAGES},
            "enrollment": "device_owner",
        },
        {
            "api_level": 35,
            "target_sdk": 35,
            "permissions": {READ_PRIVILEGED_PHONE_STATE},
            "enrollment": "work_profile",
        },
    ]
    for context in contexts:
        resolutions = resolve_all(**context)
        assert set(resolutions) == CAPABILITY_IDS
        for capability_id, result in resolutions.items():
            assert result["status"] in VALID_STATUSES, (capability_id, result)
            assert result["inferred"] is False
            assert result["evidence"]["api_level"] == context["api_level"]
