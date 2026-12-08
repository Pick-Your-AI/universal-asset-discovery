"""Versioned platform-by-permission capability matrix policy (Python 3.12+ stdlib only).

Defines the authoritative schema vocabulary, management coverage tiers
(``unmanaged``, ``managed``, ``uncertain``), asset scopes (``hardware``,
``software``), fail-closed disposition rules, and three-collection isolation
constraints for ``UAD-E11-WP20-T01`` (#843).

Key invariants:
- Every ``supported`` cell MUST cite both a pinned primary/collector ``source``
  and an existing repository ``fixture`` path. Unsupported or un-evidenced
  supported claims are rejected fail-closed.
- Uncertain, unverified, permission-denied, or visibility-filtered states MUST
  render explicitly as ``unknown`` — NEVER ``false``, ``False``, or ``0``.
- Device-control, configuration-write, and active compute/workload actions are
  always ``unsupported`` under passive Phase 1 discovery (ADR 0002).
- Unit-specific identifiers (``device_id``, ``tenant_id``, ``enrollment_id``,
  ``enrollment_uuid``, ``SerialNumber``, ``UDID``, ``IMEI``, ``MEID``, MACs,
  ``build_serial``, ``android_id``) stay confined to ``user_data`` and are
  never admitted into ``hardware_catalog`` or ``software_catalog``.
- Synthetic offline evidence never promotes ``project/platform-matrix.yaml``
  entries from ``not-yet-verified``.
"""

from __future__ import annotations

from typing import Any

CONTRACT_ID = "E11-20"
WORK_ITEM = "UAD-E11-WP20-T01"
PARENT_WORK_ITEM = "UAD-E11-WP20"
SUBTASK_FIXTURES = "UAD-E11-WP20-T01-ST01"
SUBTASK_VERIFICATION = "UAD-E11-WP20-T01-ST02"

SCHEMA_VERSION = "1.0.0"
MATRIX_VERSION = "2026.12.07-e11-wp20.1"
COLLECTOR_VERSION = "capability-matrix-1.0.0"
PLATFORM_MATRIX_STATUS = "not-yet-verified"
DOCUMENTATION_CHECKED_AT = "2026-12-07"

#: Management coverage tiers required by acceptance criteria.
MANAGEMENT_TIERS: tuple[str, ...] = ("unmanaged", "managed", "uncertain")

#: Asset scopes required by acceptance criteria.
ASSET_SCOPES: tuple[str, ...] = ("hardware", "software")

#: Allowed explicit cell dispositions (boolean False/True is strictly forbidden).
CELL_DISPOSITIONS: tuple[str, ...] = (
    "supported",
    "restricted",
    "unsupported",
    "unknown",
)

#: Dispositions that must render "unknown" in matrix displays (never "false").
UNKNOWN_RENDER_DISPOSITIONS: frozenset[str] = frozenset({"unknown"})

#: Allowed evidence grades for offline synthetic vs native proof.
ALLOWED_EVIDENCE_GRADES: tuple[str, ...] = (
    "F0-synthetic-offline",
    "F1-replay-golden",
    "F2-emulator-sandbox",
    "none-unverified",
    "explicit-exclusion",
)
SYNTHETIC_EVIDENCE_GRADES: frozenset[str] = frozenset(
    {"F0-synthetic-offline", "F1-replay-golden", "F2-emulator-sandbox"}
)

#: Pinned platform targets covered by the E11 mobile & managed capability matrix.
COVERED_PLATFORMS: tuple[str, ...] = (
    "Android",
    "iPhone",
    "iPad",
    "ChromeOS",
    "Amazon Fire OS",
)

#: Pinned official upstream documentation URLs (checked 2026-12-06 / 2026-12-07 UTC).
REFERENCE_URLS: dict[str, str] = {
    "android_package_visibility": "https://developer.android.com/training/package-visibility",
    "android_queries_element": "https://developer.android.com/guide/topics/manifest/queries-element",
    "android_query_all_packages": "https://developer.android.com/reference/android/permission/QUERY_ALL_PACKAGES",
    "android_managed_profiles": "https://developer.android.com/work/managed-profiles",
    "android_management_api": "https://developers.google.com/android/management",
    "android_device_policy_manager": "https://developer.android.com/reference/android/app/admin/DevicePolicyManager",
    "android_identifier_changes": "https://android-developers.googleblog.com/2017/04/changes-to-device-identifiers-in.html",
    "apple_uidevice": "https://developer.apple.com/documentation/uikit/uidevice",
    "apple_uidevice_name": "https://developer.apple.com/documentation/uikit/uidevice/1620015-name",
    "apple_device_management": "https://developer.apple.com/documentation/devicemanagement",
    "apple_user_enrollment": "https://support.apple.com/guide/deployment/user-enrollment-and-device-management-dep23db2037d/web",
    "apple_device_supervision": "https://support.apple.com/guide/deployment/about-device-supervision-dep1d89f0bff/web",
    "apple_shared_ipad": "https://support.apple.com/guide/deployment/shared-ipad-overview-dep9a34c2ba2/web",
    "apple_device_check": "https://developer.apple.com/documentation/devicecheck",
    "chrome_management_api": "https://developers.google.com/chrome/management",
    "chrome_management_reports": "https://developers.google.com/chrome/management/reference/rest/v1/customers.reports",
    "fireos_overview": "https://developer.amazon.com/docs/fire-tablets/fire-os-overview.html",
    "fireos_unsupported_apis": "https://developer.amazon.com/docs/fire-tablets/unsupported-android-apis.html",
}

#: Allowed source identifiers mapped to their primary repo contract/implementation.
APPROVED_SOURCES: dict[str, dict[str, str]] = {
    "android_native": {
        "contract_doc": "docs/architecture/contracts/e11-01-android-collector.md",
        "implementation": "collectors/android/collector/e11_wp01_android_collector.py",
        "reference_url": REFERENCE_URLS["android_package_visibility"],
    },
    "android_platform_registry": {
        "contract_doc": "docs/architecture/contracts/e11-02-android-platform.md",
        "implementation": "collectors/android/platform/capability_registry.py",
        "reference_url": REFERENCE_URLS["android_query_all_packages"],
    },
    "android_enterprise": {
        "contract_doc": "docs/architecture/contracts/e11-03-android-enterprise.md",
        "implementation": "collectors/android/enterprise/e11_wp03_android_enterprise.py",
        "reference_url": REFERENCE_URLS["android_management_api"],
    },
    "android_work_profile": {
        "contract_doc": "docs/architecture/contracts/e11-04-android-work-profile.md",
        "implementation": "collectors/android/work-profile/e11_wp04_work_profile.py",
        "reference_url": REFERENCE_URLS["android_managed_profiles"],
    },
    "apple_ios": {
        "contract_doc": "docs/architecture/contracts/e11-05-apple-ios.md",
        "implementation": "collectors/apple/ios/e11_wp05_ios_capability_adapter.py",
        "reference_url": REFERENCE_URLS["apple_uidevice"],
    },
    "apple_ipados": {
        "contract_doc": "docs/architecture/contracts/e11-06-apple-ipados.md",
        "implementation": "collectors/apple/ipados/e11_wp06_ipados_adapter.py",
        "reference_url": REFERENCE_URLS["apple_shared_ipad"],
    },
    "apple_mdm": {
        "contract_doc": "docs/architecture/contracts/e11-07-apple-mdm.md",
        "implementation": "collectors/apple/mdm/apple_mdm.py",
        "reference_url": REFERENCE_URLS["apple_device_management"],
    },
    "apple_supervised": {
        "contract_doc": "docs/architecture/contracts/e11-08-apple-supervised.md",
        "implementation": "collectors/apple/supervised/e11_wp08_apple_supervised.py",
        "reference_url": REFERENCE_URLS["apple_device_supervision"],
    },
    "apple_byod": {
        "contract_doc": "docs/architecture/contracts/e11-09-apple-byod.md",
        "implementation": "collectors/apple/byod/e11_wp09_apple_byod.py",
        "reference_url": REFERENCE_URLS["apple_user_enrollment"],
    },
    "chromeos_managed": {
        "contract_doc": "docs/architecture/contracts/e11-10-chromeos-managed.md",
        "implementation": "collectors/chromeos/managed/e11_wp10_chrome_management_reports.py",
        "reference_url": REFERENCE_URLS["chrome_management_reports"],
    },
    "fireos_collector": {
        "contract_doc": "docs/architecture/contracts/e11-11-fireos-collector.md",
        "implementation": "collectors/fireos/collector/e11_wp11_fireos_collector.py",
        "reference_url": REFERENCE_URLS["fireos_overview"],
    },
}

#: Approved synthetic fixture paths referenced by supported capability cells.
APPROVED_FIXTURE_PATHS: frozenset[str] = frozenset(
    {
        "collectors/android/collector/e11_wp01_synthetic_fixtures.json",
        "tests/fixtures/uad/e11/android/platform/cases.json",
        "collectors/android/enterprise/fixtures.json",
        "collectors/android/work-profile/e11_wp04_fixtures.json",
        "collectors/apple/ios/e11_wp05_ios_fixtures.json",
        "collectors/apple/ipados/e11_wp06_ipados_fixtures.json",
        "collectors/apple/mdm/fixtures.json",
        "collectors/apple/supervised/fixtures.json",
        "collectors/apple/byod/e11_wp09_fixtures.json",
        "collectors/chromeos/managed/fixtures.json",
        "tests/fixtures/uad/e11/fireos/collector/cases.json",
    }
)

#: Explicitly unsupported capabilities/claims that must always be rejected if claimed supported.
UNSUPPORTED_CAPABILITY_CLAIMS: frozenset[str] = frozenset(
    {
        "ios_unmanaged_device_wide_software_inventory",
        "ipados_unmanaged_desktop_app_enumeration",
        "ios_byod_hardware_unit_identifiers",
        "ios_attestation_as_inventory",
        "ios_ipados_capability_equivalency",
        "android_personal_to_work_cross_profile_apps",
        "chromeos_unmanaged_admin_reports",
        "fireos_google_mobile_services",
        "device_control",
        "workload_start",
        "compute_start",
        "config_write",
        "app_install",
        "EraseDevice",
        "DeviceLock",
        "wipeDevice",
        "run_benchmarks",
        "fold",
    }
)

#: Passive Phase 1 disallowed actions (ADR 0002).
PASSIVE_DISALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "device_control",
        "workload_start",
        "compute_start",
        "config_write",
        "app_install",
        "cert_install",
        "EraseDevice",
        "DeviceLock",
        "wipeDevice",
        "InstallProfile",
        "run_benchmarks",
        "project_attach",
        "fold",
    }
)

#: Unit-specific fields confined strictly to PostgreSQL user_data schema.
USER_DATA_ONLY_FIELDS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "enrollment_uuid",
        "observation_id",
        "source_record_id",
        "serial_number",
        "unit_serial",
        "SerialNumber",
        "UDID",
        "IMEI",
        "MEID",
        "WiFiMAC",
        "BluetoothMAC",
        "EthernetMAC",
        "build_serial",
        "imei",
        "mac_address",
        "android_id",
        "EnrollmentID",
        "EnrollmentUserID",
        "raw_value",
    }
)

#: Catalog-safe summary fields permitted in hardware_catalog / software_catalog projections.
CATALOG_SAFE_FIELDS: frozenset[str] = frozenset(
    {
        "platform",
        "os_family",
        "os_version",
        "architecture",
        "management_tier",
        "enrollment_mode",
        "asset_scope",
        "capability_id",
        "disposition",
        "rendered_value",
        "permissions_required",
        "source",
        "fixture",
        "evidence_grade",
    }
)


def catalog_admission(field_name: str) -> str:
    """Classify a field as ``user_data_only`` or ``catalog_safe`` (fail-closed)."""
    leaf = field_name.rsplit(".", 1)[-1]
    if field_name in USER_DATA_ONLY_FIELDS or leaf in USER_DATA_ONLY_FIELDS:
        return "user_data_only"
    if field_name in CATALOG_SAFE_FIELDS or leaf in CATALOG_SAFE_FIELDS:
        return "catalog_safe"
    return "user_data_only"


def render_disposition_value(disposition: str) -> str:
    """Render matrix cell value explicitly — never converts unknown to false."""
    if isinstance(disposition, bool) or not isinstance(disposition, str):
        raise ValueError(f"boolean_disposition_forbidden: {disposition!r}")
    if disposition not in CELL_DISPOSITIONS:
        raise ValueError(f"unknown_disposition: {disposition!r}")
    if disposition == "unknown":
        return "unknown"
    return disposition


def is_unsupported_claim(
    *,
    platform: str,
    management_tier: str,
    asset_scope: str,
    capability_id: str,
    claimed_disposition: str,
) -> tuple[bool, str | None]:
    """Return ``(True, reason_code)`` when a claim violates platform/permission bounds."""
    if isinstance(claimed_disposition, bool):
        return True, "boolean_disposition_forbidden"
    if platform not in COVERED_PLATFORMS:
        return True, "unsupported_platform"
    if management_tier not in MANAGEMENT_TIERS:
        return True, "unsupported_management_tier"
    if asset_scope not in ASSET_SCOPES:
        return True, "unsupported_asset_scope"
    if capability_id in UNSUPPORTED_CAPABILITY_CLAIMS and claimed_disposition == "supported":
        return True, "unsupported_capability_claimed_supported"

    if claimed_disposition != "supported":
        return False, None

    # Uncertain tier can never claim supported.
    if management_tier == "uncertain":
        return True, "uncertain_coverage_cannot_claim_supported"

    # Platform-specific structural exclusions.
    if platform in ("iPhone", "iPad") and management_tier == "unmanaged":
        if asset_scope == "software" and any(
            tok in capability_id
            for tok in ("device_wide", "desktop_app", "installed_application_list", "cross_app")
        ):
            return True, "app_sandbox_isolation_forbids_device_wide_software"
        if asset_scope == "hardware" and any(
            tok in capability_id for tok in ("serial", "udid", "imei", "meid", "mac")
        ):
            return True, "app_sandbox_isolation_forbids_hardware_identifiers"

    if platform == "ChromeOS" and management_tier == "unmanaged":
        return True, "unmanaged_chromeos_remains_unknown"

    if platform == "Amazon Fire OS" and (
        capability_id == "fireos_google_mobile_services"
        or (
            any(tok in capability_id.lower() for tok in ("gms", "google_play", "google_mobile_services"))
            and "no_gms" not in capability_id.lower()
            and "without_gms" not in capability_id.lower()
        )
    ):
        return True, "fireos_gms_not_supported"

    return False, None


def render_pinned_sources_table() -> str:
    """Render deterministic Markdown table of approved E11 capability sources."""
    lines = [
        "| source_id | contract | implementation | pinned_reference |",
        "|---|---|---|---|",
    ]
    for source_id in sorted(APPROVED_SOURCES):
        entry = APPROVED_SOURCES[source_id]
        lines.append(
            f"| `{source_id}` | `{entry['contract_doc']}` | "
            f"`{entry['implementation']}` | {entry['reference_url']} |"
        )
    return "\n".join(lines)


def serialize_policy_summary() -> dict[str, Any]:
    """Return a JSON-serializable summary of policy constants."""
    return {
        "contract_id": CONTRACT_ID,
        "work_item": WORK_ITEM,
        "parent_work_item": PARENT_WORK_ITEM,
        "schema_version": SCHEMA_VERSION,
        "matrix_version": MATRIX_VERSION,
        "platform_matrix_status": PLATFORM_MATRIX_STATUS,
        "management_tiers": list(MANAGEMENT_TIERS),
        "asset_scopes": list(ASSET_SCOPES),
        "cell_dispositions": list(CELL_DISPOSITIONS),
        "covered_platforms": list(COVERED_PLATFORMS),
        "approved_sources": sorted(APPROVED_SOURCES),
        "approved_fixtures": sorted(APPROVED_FIXTURE_PATHS),
    }
