"""Android API-level capability registry (Python 3.12+ standard library only).

Pins the reference platform (Android 15, API 35) and resolves each collector
capability to an explicit disposition — ``available``, ``restricted`` or
``unsupported`` — with API-level evidence. Covers package visibility
(API 30+ ``QUERY_ALL_PACKAGES`` / ``<queries>`` declarations), build fields,
and restricted identifiers (serial / IMEI vs app-scoped alternatives).

Passive Phase 1: device-control, workload and configuration-write
capabilities always resolve ``unsupported``. Unit serials and app-scoped
identities are ``user_data``-only fields and are never admissible into the
shared hardware/software catalogs. Nothing is ever inferred or fabricated:
every resolution carries ``inferred: false`` and, where a value cannot be
obtained, the disposition stays explicit.
"""
from __future__ import annotations

PINNED_PLATFORM = {"platform_version": "Android 15", "api_level": 35}

#: Pinned official references (checked 2026-12-06 UTC).
REFERENCE_URLS = {
    "package_visibility": "https://developer.android.com/training/package-visibility",
    "queries_element": "https://developer.android.com/guide/topics/manifest/queries-element",
    "query_all_packages": "https://developer.android.com/reference/android/permission/QUERY_ALL_PACKAGES",
    "play_policy": "https://support.google.com/googleplay/android-developer/answer/10158779",
    "managed_profiles": "https://developer.android.com/work/managed-profiles",
    "device_policy_manager": "https://developer.android.com/reference/android/app/admin/DevicePolicyManager",
    "android_id": "https://developer.android.com/reference/android/provider/Settings.Secure",
    "identifier_changes": "https://android-developers.googleblog.com/2017/04/changes-to-device-identifiers-in.html",
}

#: API level at which package-visibility filtering became the default.
VISIBILITY_FILTER_API = 30
#: API level at which QUERY_ALL_PACKAGES was introduced.
QUERY_ALL_PACKAGES_API = 30
#: Target SDK level at which Build.getSerial() access was restricted.
GETSERIAL_TARGET_DEPRECATION = 26
#: API level from which Device/Profile Owner may obtain serial-like identifiers.
DO_PO_SERIAL_ACCESS_API = 29
#: API level at which Settings.Secure.ANDROID_ID became available.
ANDROID_ID_API = 3
#: API level at which Build.SUPPORTED_ABIS became available.
SUPPORTED_ABIS_API = 21

READ_PRIVILEGED_PHONE_STATE = "android.permission.READ_PRIVILEGED_PHONE_STATE"
QUERY_ALL_PACKAGES = "android.permission.QUERY_ALL_PACKAGES"

MANAGED_ENROLLMENTS = ("device_owner", "profile_owner", "work_profile")

#: Build fields readable from the Build / Build.VERSION classes without permission.
BUILD_FIELDS = {
    "build.MODEL": 1,
    "build.MANUFACTURER": 1,
    "build.HARDWARE": 1,
    "build.DEVICE": 1,
    "build.PRODUCT": 1,
    "build.BRAND": 1,
    "build.BOARD": 1,
    "build.BOOTLOADER": 1,
    "build.FINGERPRINT": 1,
    "build.VERSION.RELEASE": 1,
    "build.VERSION.SDK_INT": 1,
    "build.VERSION.INCREMENTAL": 1,
    "build.TIME": 1,
    "build.SUPPORTED_ABIS": SUPPORTED_ABIS_API,
}

#: Restricted hardware identifiers: never available without privileged access.
RESTRICTED_IDENTIFIER_CAPABILITIES = frozenset({"build_serial", "imei", "mac_address"})

#: user_data-only fields: unit serials and app-scoped identities. These must
#: never be admitted into hardware_catalog or software_catalog.
USER_DATA_ONLY_CAPABILITIES = frozenset(
    {"build_serial", "imei", "mac_address", "android_id", "enrollment_uuid"}
)

#: Passive Phase 1 violations: control/write capabilities are always refused.
CONTROL_CAPABILITIES = frozenset(
    {"device_control", "workload_start", "config_write", "app_install", "cert_install"}
)

VALID_STATUSES = ("available", "restricted", "unsupported")


def _capability_ids() -> frozenset:
    ids = set(BUILD_FIELDS)
    ids.update(
        {
            "package_visibility_queries",
            "package_visibility_query_all",
            "build_serial",
            "imei",
            "mac_address",
            "android_id",
            "enrollment_uuid",
        }
    )
    return frozenset(ids)


CAPABILITY_IDS = _capability_ids()


def _evidence(reason_code: str, api_level: int, detail: str | None = None, references: tuple[str, ...] = ()) -> dict:
    entry: dict = {"reason_code": reason_code, "api_level": api_level}
    if detail:
        entry["detail"] = detail
    if references:
        entry["references"] = list(references)
    return entry


def _resolve_queries_visibility(api_level: int, references: tuple[str, ...]) -> dict:
    # Pre-30 legacy full visibility; API 30+ via <queries> manifest
    # declarations (no runtime permission needed).
    reason = (
        "legacy_full_visibility"
        if api_level < VISIBILITY_FILTER_API
        else "queries_declaration"
    )
    return {
        "capability_id": "package_visibility_queries",
        "status": "available",
        "inferred": False,
        "evidence": _evidence(reason, api_level, "manifest <queries> declarations apply from API 30", references),
    }


def resolve_capability(
    capability_id: str,
    *,
    api_level: int,
    target_sdk: int,
    permissions: set[str] | tuple[str, ...] | list[str] = (),
    enrollment: str = "none",
) -> dict:
    """Resolve one capability to available / restricted / unsupported with evidence."""
    if isinstance(api_level, bool) or not isinstance(api_level, int) or api_level < 1:
        raise ValueError(f"invalid api_level: {api_level!r}")
    if isinstance(target_sdk, bool) or not isinstance(target_sdk, int) or target_sdk < 1:
        raise ValueError(f"invalid target_sdk: {target_sdk!r}")
    granted = set(permissions)

    if capability_id in CONTROL_CAPABILITIES:
        return {
            "capability_id": capability_id,
            "status": "unsupported",
            "inferred": False,
            "evidence": _evidence(
                "passive_phase1_violation",
                api_level,
                "device-control/workload/config capabilities are never exercised in passive Phase 1",
            ),
        }

    if capability_id not in CAPABILITY_IDS:
        return {
            "capability_id": capability_id,
            "status": "unsupported",
            "inferred": False,
            "evidence": _evidence(
                "unknown_capability",
                api_level,
                "out-of-scope capability; nothing is inferred",
            ),
        }

    if capability_id in ("package_visibility_queries", "package_visibility_query_all"):
        if capability_id == "package_visibility_query_all" and api_level < QUERY_ALL_PACKAGES_API:
            return {
                "capability_id": capability_id,
                "status": "unsupported",
                "inferred": False,
                "evidence": _evidence(
                    "api_not_available",
                    api_level,
                    f"QUERY_ALL_PACKAGES requires API {QUERY_ALL_PACKAGES_API}+",
                    (REFERENCE_URLS["query_all_packages"],),
                ),
            }
        if capability_id == "package_visibility_query_all" and api_level >= QUERY_ALL_PACKAGES_API:
            if QUERY_ALL_PACKAGES not in granted:
                return {
                    "capability_id": capability_id,
                    "status": "restricted",
                    "inferred": False,
                    "evidence": _evidence(
                        "permission_denied",
                        api_level,
                        "QUERY_ALL_PACKAGES is a restricted permission",
                        (REFERENCE_URLS["query_all_packages"],),
                    ),
                }
            if enrollment in ("device_owner", "profile_owner"):
                return {
                    "capability_id": capability_id,
                    "status": "available",
                    "inferred": False,
                    "evidence": _evidence(
                        "enterprise_exception",
                        api_level,
                        "approved Device/Profile Owner enrollment",
                        (REFERENCE_URLS["play_policy"],),
                    ),
                }
            return {
                "capability_id": capability_id,
                "status": "restricted",
                "inferred": False,
                "evidence": _evidence(
                    "play_policy_requires_management",
                    api_level,
                    "granted but outside approved enterprise enrollment",
                    (REFERENCE_URLS["play_policy"],),
                ),
            }
        return _resolve_queries_visibility(
            api_level,
            (REFERENCE_URLS["package_visibility"], REFERENCE_URLS["queries_element"]),
        )

    if capability_id in BUILD_FIELDS:
        introduced = BUILD_FIELDS[capability_id]
        if api_level < introduced:
            return {
                "capability_id": capability_id,
                "status": "unsupported",
                "inferred": False,
                "evidence": _evidence("api_not_available", api_level, f"introduced at API {introduced}"),
            }
        return {
            "capability_id": capability_id,
            "status": "available",
            "inferred": False,
            "evidence": _evidence("build_field_public", api_level, "public Build field, no permission required"),
        }

    if capability_id == "build_serial":
        if target_sdk < GETSERIAL_TARGET_DEPRECATION:
            return {
                "capability_id": capability_id,
                "status": "available",
                "inferred": False,
                "evidence": _evidence(
                    "pre_deprecation",
                    api_level,
                    f"Build.getSerial() unrestricted below target SDK {GETSERIAL_TARGET_DEPRECATION}",
                    (REFERENCE_URLS["identifier_changes"],),
                ),
            }
        if READ_PRIVILEGED_PHONE_STATE in granted:
            return {
                "capability_id": capability_id,
                "status": "available",
                "inferred": False,
                "evidence": _evidence("privileged_permission", api_level, READ_PRIVILEGED_PHONE_STATE),
            }
        if api_level >= DO_PO_SERIAL_ACCESS_API and enrollment in ("device_owner", "profile_owner"):
            return {
                "capability_id": capability_id,
                "status": "available",
                "inferred": False,
                "evidence": _evidence(
                    "device_owner_profile_owner_exception",
                    api_level,
                    f"Device/Profile Owner serial access from API {DO_PO_SERIAL_ACCESS_API}",
                    (REFERENCE_URLS["device_policy_manager"],),
                ),
            }
        return {
            "capability_id": capability_id,
            "status": "restricted",
            "inferred": False,
            "evidence": _evidence(
                "os_permission_limited",
                api_level,
                "serial is omitted when denied; never fabricated",
                (REFERENCE_URLS["identifier_changes"],),
            ),
        }

    if capability_id == "imei":
        if READ_PRIVILEGED_PHONE_STATE in granted:
            return {
                "capability_id": capability_id,
                "status": "available",
                "inferred": False,
                "evidence": _evidence("privileged_permission", api_level, READ_PRIVILEGED_PHONE_STATE),
            }
        return {
            "capability_id": capability_id,
            "status": "restricted",
            "inferred": False,
            "evidence": _evidence(
                "os_permission_limited",
                api_level,
                "IMEI requires privileged access; omitted when denied",
            ),
        }

    if capability_id == "mac_address":
        return {
            "capability_id": capability_id,
            "status": "restricted",
            "inferred": False,
            "evidence": _evidence(
                "os_permission_limited",
                api_level,
                "real device MAC requires privileged access; app-scoped random MAC is not a unit identifier",
            ),
        }

    if capability_id == "android_id":
        if api_level < ANDROID_ID_API:
            return {
                "capability_id": capability_id,
                "status": "unsupported",
                "inferred": False,
                "evidence": _evidence("api_not_available", api_level, f"ANDROID_ID introduced at API {ANDROID_ID_API}"),
            }
        return {
            "capability_id": capability_id,
            "status": "available",
            "inferred": False,
            "evidence": _evidence(
                "app_scoped",
                api_level,
                "Settings.Secure.ANDROID_ID: app-signing-key and user scoped",
                (REFERENCE_URLS["android_id"],),
            ),
        }

    if capability_id == "enrollment_uuid":
        return {
            "capability_id": capability_id,
            "status": "available",
            "inferred": False,
            "evidence": _evidence(
                "collector_generated_app_scoped_uuid",
                api_level,
                "app-scoped enrollment UUID replaces restricted serial/IMEI",
            ),
        }

    raise AssertionError(f"unreachable: {capability_id!r}")


def resolve_all(
    *,
    api_level: int,
    target_sdk: int,
    permissions: set[str] | tuple[str, ...] | list[str] = (),
    enrollment: str = "none",
) -> dict:
    """Resolve the whole registry for one context; returns {capability_id: resolution}."""
    return {
        capability_id: resolve_capability(
            capability_id,
            api_level=api_level,
            target_sdk=target_sdk,
            permissions=permissions,
            enrollment=enrollment,
        )
        for capability_id in sorted(CAPABILITY_IDS)
    }


def catalog_admission(capability_id: str) -> str:
    """Where a capability's values may be stored: user_data_only, catalog_safe or unsupported."""
    if capability_id in USER_DATA_ONLY_CAPABILITIES:
        return "user_data_only"
    if capability_id in CAPABILITY_IDS:
        return "catalog_safe"
    return "unsupported"


def is_restricted_identifier(capability_id: str) -> bool:
    return capability_id in RESTRICTED_IDENTIFIER_CAPABILITIES


def is_passive_control(capability_id: str) -> bool:
    return capability_id in CONTROL_CAPABILITIES
