"""Offline contract verification suite for UAD-E11-WP02-T01-ST02 (#790).

Verifies the Android native API integration contract
(``docs/architecture/contracts/e11-02-android-platform.md``) and parent T01
collector capability registry
(``collectors/android/platform/capability_registry.py``, #773) against the
sibling ST01 synthetic fixtures at
``tests/fixtures/uad/e11/android/platform/cases.json`` (#789).

Package-specific invariant:
    Each field reports available, restricted or unsupported with API-level
    evidence; use app-scoped enrollment UUID, not restricted serial/IMEI.

Enforces:
    - All ST01 matrix cases, full-registry sweeps, negative controls, and
      synthetic envelopes against the real collector module.
    - Explicit separation of ``unknown`` (unregistered/unobservable) from
      ``denied``/``restricted`` permission dispositions, with zero fabrication
      (``inferred: false``).
    - Zero device-control commands (passive Phase 1 control capabilities always
      resolve ``unsupported`` with ``passive_phase1_violation``; no subprocess,
      ADB, or network side effects in the collector module).
    - Explicit reporting of unexercised live-device/framework capabilities.

Python 3.12+ standard library only (with pytest); 100% offline.
"""
from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
UNIT_TEST_PATH = ROOT / "tests" / "unit" / "test_android_capability_registry.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "e11" / "android" / "platform" / "cases.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-02-android-platform.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

REGISTRY_MODULE_KEY = "uad_e11_wp02_st02_capability_registry"

INVARIANT_STATEMENT = (
    "Each field reports available, restricted or unsupported with API-level evidence; "
    "use app-scoped enrollment UUID, not restricted serial/IMEI."
)

DENIED_REASON_CODES = frozenset(
    {
        "permission_denied",
        "os_permission_limited",
        "play_policy_requires_management",
    }
)

EXPECTED_BUILD_FIELDS = frozenset(
    {
        "build.MODEL",
        "build.MANUFACTURER",
        "build.HARDWARE",
        "build.DEVICE",
        "build.PRODUCT",
        "build.BRAND",
        "build.BOARD",
        "build.BOOTLOADER",
        "build.FINGERPRINT",
        "build.VERSION.RELEASE",
        "build.VERSION.SDK_INT",
        "build.VERSION.INCREMENTAL",
        "build.TIME",
        "build.SUPPORTED_ABIS",
    }
)

EXPECTED_CONTROL_CAPABILITIES = frozenset(
    {
        "device_control",
        "workload_start",
        "config_write",
        "app_install",
        "cert_install",
    }
)

# Explicit record of capabilities not exercised in offline contract verification.
UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-android-package-manager-queries",
        "capability": "Live Android 15 (API 35) PackageManager <queries> and QUERY_ALL_PACKAGES IPC",
        "reason": "Offline verification checks the pure-Python capability registry against synthetic fixtures; no Android device or emulator is attached.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-android-framework-identifier-traps",
        "capability": "Live android.os.Build.getSerial(), TelephonyManager.getImei(), and Settings.Secure.ANDROID_ID binder calls",
        "reason": "SecurityException and privileged permission enforcement on real Android framework APIs require an instrumented device runtime.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-enterprise-dpc-enrollment-boundaries",
        "capability": "Live DevicePolicyManager Device Owner, Profile Owner, and Work Profile cross-profile isolation",
        "reason": "Enrollment modes are passed as synthetic context parameters; live DPC provisioning is not exercised offline.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-play-policy-review-enforcement",
        "capability": "Google Play Console QUERY_ALL_PACKAGES policy declaration and store distribution review",
        "reason": "External store policy gate outside local repository execution.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
    {
        "id": "live-postgres-three-collections-persistence",
        "capability": "Live PostgreSQL user_data, hardware_catalog, and software_catalog table writes",
        "reason": "Catalog isolation is verified via catalog_admission() and synthetic envelope projections rather than a live database.",
        "status": "unexercised_offline",
        "device_runtime_proven": False,
    },
)


def _load_registry_module() -> Any:
    if REGISTRY_MODULE_KEY in sys.modules:
        return sys.modules[REGISTRY_MODULE_KEY]
    spec = importlib.util.spec_from_file_location(REGISTRY_MODULE_KEY, REGISTRY_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load capability registry from {REGISTRY_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[REGISTRY_MODULE_KEY] = mod
    spec.loader.exec_module(mod)
    return mod


registry = _load_registry_module()
REGISTRY_SRC: str = REGISTRY_PATH.read_text(encoding="utf-8")
UNIT_TEST_SRC: str = UNIT_TEST_PATH.read_text(encoding="utf-8")
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
FIXTURE_RAW: str = FIXTURE_PATH.read_text(encoding="utf-8")
FIXTURE: dict[str, Any] = json.loads(FIXTURE_RAW)


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee all verification runs offline with zero external commands."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess execution forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess execution forbidden"),
        ),
    ):
        yield


def build_contract_verification_report() -> dict[str, Any]:
    """Return a deterministic verification summary for UAD-E11-WP02-T01-ST02."""
    return {
        "work_item": "UAD-E11-WP02-T01-ST02",
        "issue": 790,
        "parent_work_item": "UAD-E11-WP02-T01",
        "parent_issue": 773,
        "sibling_fixture_work_item": "UAD-E11-WP02-T01-ST01",
        "sibling_fixture_issue": 789,
        "contract": "uad.e11.android.platform",
        "contract_version": FIXTURE["contract_version"],
        "pinned_platform": dict(registry.PINNED_PLATFORM),
        "invariant": INVARIANT_STATEMENT,
        "exercised": {
            "registered_capabilities": len(registry.CAPABILITY_IDS),
            "build_fields": len(registry.BUILD_FIELDS),
            "control_capabilities": len(registry.CONTROL_CAPABILITIES),
            "matrix_cases": len(FIXTURE["matrix_cases"]),
            "full_registry_sweeps": len(FIXTURE["full_registry_sweeps"]),
            "negative_controls": len(FIXTURE["negative_controls"]),
            "synthetic_envelopes": len(FIXTURE["synthetic_envelopes"]),
        },
        "offline_only": True,
        "live_device_used": False,
        "device_runtime_proven": False,
        "zero_device_control_commands": True,
        "unknown_denied_separated": True,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Module loading, contract document & three-collections alignment -------


def test_registry_loaded_under_per_wp_sys_modules_key() -> None:
    assert REGISTRY_MODULE_KEY in sys.modules
    assert sys.modules[REGISTRY_MODULE_KEY] is registry
    assert registry.__file__ == str(REGISTRY_PATH)


def test_contract_doc_three_collections_and_unit_suite_align() -> None:
    assert "UAD-E11-WP02-T01" in CONTRACT_DOC
    assert "#773" in CONTRACT_DOC
    assert "collectors/android/platform/capability_registry.py" in CONTRACT_DOC
    assert "tests/unit/test_android_capability_registry.py" in CONTRACT_DOC
    assert "Android 15 (API level 35)" in CONTRACT_DOC
    assert registry.PINNED_PLATFORM == {"platform_version": "Android 15", "api_level": 35}

    for status in registry.VALID_STATUSES:
        assert status in CONTRACT_DOC
    for url in registry.REFERENCE_URLS.values():
        assert url in CONTRACT_DOC, url
    for field in EXPECTED_BUILD_FIELDS:
        assert field in CONTRACT_DOC, field
    for cap in EXPECTED_CONTROL_CAPABILITIES:
        assert cap in CONTRACT_DOC, cap
    for cap in registry.USER_DATA_ONLY_CAPABILITIES:
        assert cap in CONTRACT_DOC, cap

    assert "unknown" in CONTRACT_DOC
    assert "uninstalled_inferred" in CONTRACT_DOC
    assert 'cross_profile_visibility: "unknown"' in CONTRACT_DOC
    assert "enrollment_uuid" in CONTRACT_DOC

    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC
    assert "Physical serial numbers" in THREE_COLLECTIONS_DOC

    assert UNIT_TEST_PATH.is_file()
    assert "resolve_capability" in UNIT_TEST_SRC
    assert "resolve_all" in UNIT_TEST_SRC
    assert "catalog_admission" in UNIT_TEST_SRC


# --- 2. ST01 fixture metadata, secret hygiene & completeness ------------------


def test_st01_fixture_metadata_and_secret_hygiene() -> None:
    assert FIXTURE["contract"] == "uad.e11.android.platform"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E11-WP02-T01-ST01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP02-T01"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["pinned_platform"] == registry.PINNED_PLATFORM

    assert "BEGIN " not in FIXTURE_RAW
    assert not re.search(r"AKIA[0-9A-Z]{16}", FIXTURE_RAW)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", FIXTURE_RAW)
    assert not re.search(r"xox[baprs]-[A-Za-z0-9-]{10,}", FIXTURE_RAW)
    assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", FIXTURE_RAW)


def test_registry_inventory_constants_match_contract() -> None:
    assert frozenset(registry.BUILD_FIELDS) == EXPECTED_BUILD_FIELDS
    assert registry.CONTROL_CAPABILITIES == EXPECTED_CONTROL_CAPABILITIES
    assert registry.CAPABILITY_IDS.isdisjoint(registry.CONTROL_CAPABILITIES)
    assert registry.USER_DATA_ONLY_CAPABILITIES == frozenset(
        {"build_serial", "imei", "mac_address", "android_id", "enrollment_uuid"}
    )
    assert registry.RESTRICTED_IDENTIFIER_CAPABILITIES == frozenset(
        {"build_serial", "imei", "mac_address"}
    )
    assert len(registry.CAPABILITY_IDS) == 21


# --- 3. ST01 matrix cases, sweeps, negative controls & synthetic envelopes ----


@pytest.mark.parametrize(
    "case",
    FIXTURE["matrix_cases"],
    ids=[case["id"] for case in FIXTURE["matrix_cases"]],
)
def test_st01_matrix_cases_against_real_registry(case: dict[str, Any]) -> None:
    inp = case["input"]
    expected = case["expected"]

    result = registry.resolve_capability(
        inp["capability_id"],
        api_level=inp["api_level"],
        target_sdk=inp["target_sdk"],
        permissions=inp["permissions"],
        enrollment=inp["enrollment"],
    )

    assert set(result) == {"capability_id", "status", "inferred", "evidence"}
    assert "value" not in result
    assert result["capability_id"] == inp["capability_id"]
    assert result["status"] == expected["status"]
    assert result["status"] in registry.VALID_STATUSES
    assert result["inferred"] is expected["inferred"] is False
    assert result["evidence"]["reason_code"] == expected["reason_code"]
    assert result["evidence"]["api_level"] == expected["api_level"]

    assert registry.catalog_admission(inp["capability_id"]) == expected["catalog_admission"]
    assert (
        registry.is_restricted_identifier(inp["capability_id"])
        is expected["is_restricted_identifier"]
    )
    assert registry.is_passive_control(inp["capability_id"]) is expected["is_passive_control"]


@pytest.mark.parametrize(
    "sweep",
    FIXTURE["full_registry_sweeps"],
    ids=[sweep["id"] for sweep in FIXTURE["full_registry_sweeps"]],
)
def test_st01_full_registry_sweeps(sweep: dict[str, Any]) -> None:
    ctx = sweep["context"]
    resolutions = registry.resolve_all(
        api_level=ctx["api_level"],
        target_sdk=ctx["target_sdk"],
        permissions=ctx["permissions"],
        enrollment=ctx["enrollment"],
    )

    assert set(resolutions) == registry.CAPABILITY_IDS
    for capability_id, resolution in resolutions.items():
        assert resolution["capability_id"] == capability_id
        assert resolution["status"] in registry.VALID_STATUSES
        assert resolution["inferred"] is False
        assert "value" not in resolution
        assert resolution["evidence"]["api_level"] == ctx["api_level"]
        assert resolution["evidence"]["reason_code"]

    for capability_id, expected_status in sweep["expected_statuses"].items():
        assert resolutions[capability_id]["status"] == expected_status, capability_id

    for build_field in registry.BUILD_FIELDS:
        assert resolutions[build_field]["status"] == "available", build_field


@pytest.mark.parametrize(
    "control",
    [c for c in FIXTURE["negative_controls"] if c["kind"] == "platform_exception_input"],
    ids=[
        c["id"]
        for c in FIXTURE["negative_controls"]
        if c["kind"] == "platform_exception_input"
    ],
)
def test_st01_negative_controls_invalid_inputs(control: dict[str, Any]) -> None:
    inp = control["input"]
    expected = control["expected"]
    assert expected["raises"] == "ValueError"

    with pytest.raises(ValueError, match=expected["message_contains"]):
        registry.resolve_capability(
            inp["capability_id"],
            api_level=inp["api_level"],
            target_sdk=inp["target_sdk"],
            permissions=inp["permissions"],
            enrollment=inp["enrollment"],
        )


@pytest.mark.parametrize(
    "control",
    [c for c in FIXTURE["negative_controls"] if c["kind"] == "passive_phase1_control"],
    ids=[
        c["id"]
        for c in FIXTURE["negative_controls"]
        if c["kind"] == "passive_phase1_control"
    ],
)
def test_st01_negative_controls_passive_controls(control: dict[str, Any]) -> None:
    inp = control["input"]
    expected = control["expected"]

    result = registry.resolve_capability(
        inp["capability_id"],
        api_level=inp["api_level"],
        target_sdk=inp["target_sdk"],
        permissions=inp["permissions"],
        enrollment=inp["enrollment"],
    )
    assert result["status"] == expected["status"] == "unsupported"
    assert result["inferred"] is expected["inferred"] is False
    assert result["evidence"]["reason_code"] == expected["reason_code"] == "passive_phase1_violation"
    assert registry.catalog_admission(inp["capability_id"]) == expected["catalog_admission"]
    assert registry.is_passive_control(inp["capability_id"]) is expected["is_passive_control"] is True


@pytest.mark.parametrize(
    "control",
    [c for c in FIXTURE["negative_controls"] if c["kind"] == "unknown_capability"],
    ids=[
        c["id"]
        for c in FIXTURE["negative_controls"]
        if c["kind"] == "unknown_capability"
    ],
)
def test_st01_negative_controls_unknown_capabilities(control: dict[str, Any]) -> None:
    inp = control["input"]
    expected = control["expected"]

    result = registry.resolve_capability(
        inp["capability_id"],
        api_level=inp["api_level"],
        target_sdk=inp["target_sdk"],
        permissions=inp["permissions"],
        enrollment=inp["enrollment"],
    )
    assert result["status"] == expected["status"] == "unsupported"
    assert result["inferred"] is expected["inferred"] is False
    assert result["evidence"]["reason_code"] == expected["reason_code"] == "unknown_capability"
    assert registry.catalog_admission(inp["capability_id"]) == expected["catalog_admission"]
    assert registry.is_passive_control(inp["capability_id"]) is expected["is_passive_control"] is False


def test_st01_negative_controls_catalog_boundary() -> None:
    boundary_controls = [
        c for c in FIXTURE["negative_controls"] if c["kind"] == "catalog_boundary"
    ]
    assert len(boundary_controls) == 1
    control = boundary_controls[0]
    assert set(control["capabilities"]) == registry.USER_DATA_ONLY_CAPABILITIES
    for cap in control["capabilities"]:
        assert registry.catalog_admission(cap) == control["expected"]["catalog_admission"]
        assert registry.catalog_admission(cap) != "catalog_safe"


@pytest.mark.parametrize(
    "envelope",
    FIXTURE["synthetic_envelopes"],
    ids=[env["id"] for env in FIXTURE["synthetic_envelopes"]],
)
def test_st01_synthetic_envelopes_use_enrollment_uuid_and_isolate_catalogs(
    envelope: dict[str, Any],
) -> None:
    ctx = envelope["context"]
    resolutions = registry.resolve_all(
        api_level=ctx["api_level"],
        target_sdk=ctx["target_sdk"],
        permissions=ctx["permissions"],
        enrollment=ctx["enrollment"],
    )

    assert resolutions["enrollment_uuid"]["status"] == "available"
    enrollment_uuid = envelope["user_data"]["enrollment_uuid"]
    assert str(uuid.UUID(enrollment_uuid)) == enrollment_uuid
    assert envelope["user_data"]["cross_profile_visibility"] == "unknown"

    for field in envelope["user_data"]["omitted_restricted_fields"]:
        assert resolutions[field]["status"] == "restricted"
        assert field not in envelope["user_data"]
        assert field not in envelope["hardware_catalog_projection"]
        assert field not in envelope["software_catalog_projection"]

    for catalog_key in (
        *envelope["hardware_catalog_projection"].keys(),
        *envelope["software_catalog_projection"].keys(),
    ):
        assert catalog_key not in registry.USER_DATA_ONLY_CAPABILITIES
        if catalog_key in registry.CAPABILITY_IDS:
            assert registry.catalog_admission(catalog_key) == "catalog_safe"


# --- 4. Package-specific invariants & exhaustive API-level matrix -----------


def test_package_invariant_every_field_has_api_level_evidence_across_matrix() -> None:
    api_levels = (1, 2, 3, 20, 21, 25, 26, 28, 29, 30, 35)
    target_sdks = (25, 26, 29, 30, 35)
    permission_sets = (
        (),
        (registry.QUERY_ALL_PACKAGES,),
        (registry.READ_PRIVILEGED_PHONE_STATE,),
        (registry.QUERY_ALL_PACKAGES, registry.READ_PRIVILEGED_PHONE_STATE),
    )
    enrollments = ("none", "work_profile", "device_owner", "profile_owner")

    for api_level in api_levels:
        for target_sdk in target_sdks:
            for permissions in permission_sets:
                for enrollment in enrollments:
                    resolutions = registry.resolve_all(
                        api_level=api_level,
                        target_sdk=target_sdk,
                        permissions=permissions,
                        enrollment=enrollment,
                    )
                    assert set(resolutions) == registry.CAPABILITY_IDS
                    for cap_id, res in resolutions.items():
                        assert res["capability_id"] == cap_id
                        assert res["status"] in registry.VALID_STATUSES
                        assert res["inferred"] is False
                        assert "value" not in res
                        evidence = res["evidence"]
                        assert isinstance(evidence["reason_code"], str)
                        assert evidence["reason_code"]
                        assert evidence["api_level"] == api_level
                        # enrollment_uuid is always available as the primary app-scoped identity
                        if cap_id == "enrollment_uuid":
                            assert res["status"] == "available"
                            assert (
                                evidence["reason_code"]
                                == "collector_generated_app_scoped_uuid"
                            )
                        # mac_address never leaks as a device unit identifier
                        if cap_id == "mac_address":
                            assert res["status"] == "restricted"
                            assert evidence["reason_code"] == "os_permission_limited"


def test_package_invariant_enrollment_uuid_replaces_restricted_serial_and_imei() -> None:
    # Default Android 15 unmanaged context: serial & IMEI restricted, enrollment_uuid available.
    res = registry.resolve_all(api_level=35, target_sdk=35, permissions=(), enrollment="none")
    assert res["build_serial"]["status"] == "restricted"
    assert res["imei"]["status"] == "restricted"
    assert res["mac_address"]["status"] == "restricted"
    assert res["enrollment_uuid"]["status"] == "available"
    assert res["android_id"]["status"] == "available"

    assert registry.is_restricted_identifier("build_serial") is True
    assert registry.is_restricted_identifier("imei") is True
    assert registry.is_restricted_identifier("mac_address") is True
    assert registry.is_restricted_identifier("enrollment_uuid") is False
    assert registry.is_restricted_identifier("android_id") is False

    # All unit identities stay strictly inside user_data_only, never catalog_safe.
    for cap in ("build_serial", "imei", "mac_address", "android_id", "enrollment_uuid"):
        assert registry.catalog_admission(cap) == "user_data_only"

    # Non-unit Build fields and package visibility metadata are catalog_safe.
    for cap in (*registry.BUILD_FIELDS, "package_visibility_queries", "package_visibility_query_all"):
        assert registry.catalog_admission(cap) == "catalog_safe"


def test_build_field_and_identifier_api_thresholds() -> None:
    # Build.SUPPORTED_ABIS introduced at API 21; all other Build fields at API 1.
    for field in registry.BUILD_FIELDS:
        if field == "build.SUPPORTED_ABIS":
            assert registry.resolve_capability(field, api_level=20, target_sdk=20)["status"] == "unsupported"
            assert registry.resolve_capability(field, api_level=21, target_sdk=21)["status"] == "available"
        else:
            assert registry.resolve_capability(field, api_level=1, target_sdk=1)["status"] == "available"

    # Settings.Secure.ANDROID_ID introduced at API 3.
    assert registry.resolve_capability("android_id", api_level=2, target_sdk=2)["status"] == "unsupported"
    assert registry.resolve_capability("android_id", api_level=3, target_sdk=3)["status"] == "available"

    # Build.getSerial() DO/PO exception activates at API 29, not API 28.
    pre_do = registry.resolve_capability(
        "build_serial", api_level=28, target_sdk=28, enrollment="device_owner"
    )
    assert pre_do["status"] == "restricted"
    at_do = registry.resolve_capability(
        "build_serial", api_level=29, target_sdk=29, enrollment="device_owner"
    )
    assert at_do["status"] == "available"
    assert at_do["evidence"]["reason_code"] == "device_owner_profile_owner_exception"


# --- 5. Explicit unknown / denied separation --------------------------------


def test_explicit_unknown_vs_denied_separation() -> None:
    denied_cases = [
        registry.resolve_capability(
            "package_visibility_query_all",
            api_level=35,
            target_sdk=35,
            permissions=(),
            enrollment="none",
        ),
        registry.resolve_capability(
            "package_visibility_query_all",
            api_level=35,
            target_sdk=35,
            permissions=(registry.QUERY_ALL_PACKAGES,),
            enrollment="none",
        ),
        registry.resolve_capability(
            "build_serial",
            api_level=35,
            target_sdk=35,
            permissions=(),
            enrollment="none",
        ),
        registry.resolve_capability(
            "imei",
            api_level=35,
            target_sdk=35,
            permissions=(),
            enrollment="device_owner",
        ),
        registry.resolve_capability(
            "mac_address",
            api_level=35,
            target_sdk=35,
            permissions=(registry.READ_PRIVILEGED_PHONE_STATE,),
            enrollment="device_owner",
        ),
    ]
    for denied in denied_cases:
        assert denied["status"] == "restricted"
        assert denied["inferred"] is False
        assert denied["evidence"]["reason_code"] in DENIED_REASON_CODES
        assert denied["evidence"]["reason_code"] != "unknown_capability"

    unknown_cases = [
        registry.resolve_capability(cap, api_level=35, target_sdk=35)
        for cap in ("ios_installed_apps", "android_root_shell", "unregistered_probe_xyz")
    ]
    for unknown in unknown_cases:
        assert unknown["status"] == "unsupported"
        assert unknown["inferred"] is False
        assert unknown["evidence"]["reason_code"] == "unknown_capability"
        assert unknown["evidence"]["reason_code"] not in DENIED_REASON_CODES
        assert registry.catalog_admission(unknown["capability_id"]) == "unsupported"
        assert registry.is_passive_control(unknown["capability_id"]) is False

    # Synthetic envelopes explicitly keep cross_profile_visibility as "unknown"
    # (never "uninstalled_inferred") separately from omitted_restricted_fields.
    for env in FIXTURE["synthetic_envelopes"]:
        assert env["user_data"]["cross_profile_visibility"] == "unknown"
        assert env["user_data"]["cross_profile_visibility"] != "uninstalled_inferred"
        assert env["user_data"]["omitted_restricted_fields"]


@pytest.mark.parametrize(
    ("bad_api", "bad_sdk", "err_match"),
    [
        (0, 35, "invalid api_level"),
        (-10, 35, "invalid api_level"),
        (True, 35, "invalid api_level"),
        ("35", 35, "invalid api_level"),
        (35, 0, "invalid target_sdk"),
        (35, -1, "invalid target_sdk"),
        (35, False, "invalid target_sdk"),
        (35, "35", "invalid target_sdk"),
    ],
)
def test_invalid_platform_inputs_fail_closed(
    bad_api: Any, bad_sdk: Any, err_match: str
) -> None:
    with pytest.raises(ValueError, match=err_match):
        registry.resolve_capability("build.MODEL", api_level=bad_api, target_sdk=bad_sdk)


# --- 6. Zero device-control commands ----------------------------------------


def test_zero_device_control_commands_at_runtime_and_in_source_ast() -> None:
    # Runtime enforcement: every control capability is always unsupported across all contexts.
    for cap in EXPECTED_CONTROL_CAPABILITIES:
        assert registry.is_passive_control(cap) is True
        assert registry.catalog_admission(cap) == "unsupported"
        for api_level in (21, 29, 30, 35):
            for enrollment in ("none", "work_profile", "device_owner", "profile_owner"):
                res = registry.resolve_capability(
                    cap,
                    api_level=api_level,
                    target_sdk=api_level,
                    permissions=(
                        registry.QUERY_ALL_PACKAGES,
                        registry.READ_PRIVILEGED_PHONE_STATE,
                    ),
                    enrollment=enrollment,
                )
                assert res["status"] == "unsupported"
                assert res["inferred"] is False
                assert res["evidence"]["reason_code"] == "passive_phase1_violation"

    # Static AST check: collector module uses stdlib-only passive resolution with
    # zero subprocess, shell, ADB, or network imports/calls.
    tree = ast.parse(REGISTRY_SRC)
    imported_modules: set[str] = set()
    called_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                called_names.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                called_names.add(node.func.attr)

    forbidden_modules = {"subprocess", "os", "socket", "urllib", "http", "shutil", "pty"}
    assert imported_modules.isdisjoint(forbidden_modules)
    assert imported_modules <= {"__future__"}
    assert called_names.isdisjoint({"system", "popen", "run", "Popen", "eval", "exec", "create_connection"})


# --- 7. Explicit unexercised-capability reporting ---------------------------


def test_unexercised_capabilities_are_explicitly_reported_without_inference() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E11-WP02-T01-ST02"
    assert report["issue"] == 790
    assert report["parent_issue"] == 773
    assert report["sibling_fixture_issue"] == 789
    assert report["offline_only"] is True
    assert report["live_device_used"] is False
    assert report["device_runtime_proven"] is False
    assert report["zero_device_control_commands"] is True
    assert report["unknown_denied_separated"] is True
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["exercised"]["registered_capabilities"] == len(registry.CAPABILITY_IDS)
    assert report["exercised"]["matrix_cases"] == len(FIXTURE["matrix_cases"])

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    ids = [item["id"] for item in unexercised]
    assert len(ids) == len(set(ids))
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["status"] == "unexercised_offline"
        assert item["device_runtime_proven"] is False
