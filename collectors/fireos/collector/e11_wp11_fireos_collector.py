"""Fire OS passive API qualification and offline collector (Python 3.12+ stdlib only).

Implements UAD-E11-WP11-T01 (#782) under parent UAD-E11-WP11 (#766), building
on the Android API-level capability registry (UAD-E11-WP02-T01 / #773) at
``collectors/android/platform/capability_registry.py``.

Key invariants enforced by this module:
- Passive Phase 1 only: zero device-control, workload, config-write, or install
  actions are permitted; all control capabilities resolve ``unsupported`` with
  ``passive_phase1_violation``.
- Google services degradation: Amazon Fire OS omits Google Mobile Services
  (GMS). The collector degrades cleanly without GMS rather than failing,
  reporting GMS-dependent capabilities as ``unsupported`` (``degraded: True``,
  ``reason_code: "google_services_unavailable"``, ``inferred: false``) while
  retaining AOSP-compatible passive inventory.
- Unsupported Fire models and package visibility remain explicitly ``unknown``:
  unrecognized models or unverified Fire OS variants are never promoted via
  Android parity, and undeclared/cross-profile/unverified packages remain
  ``unknown`` (never ``uninstalled_inferred``).
- Three-collection isolation: unit-specific records (``device_id``,
  ``tenant_id``, ``enrollment_uuid``, ``android_id``, ``build_serial``,
  ``imei``, ``mac_address``) remain strictly inside ``user_data`` and are
  rejected from ``hardware_catalog`` and ``software_catalog``.
- Zero live network I/O, zero ADB/shell calls, 100% offline synthetic/sanitized
  input processing.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
import hashlib
import importlib.util
from pathlib import Path
import re
import sys
from typing import Any
import uuid

REPO_ROOT = Path(__file__).resolve().parents[3]
ANDROID_REGISTRY_PATH = REPO_ROOT / "collectors" / "android" / "platform" / "capability_registry.py"


def _load_android_registry() -> Any:
    """Load the Android capability registry cleanly via spec_from_file_location."""
    mod_name = "e11_wp11_dep_android_capability_registry"
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", None) == str(ANDROID_REGISTRY_PATH):
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, ANDROID_REGISTRY_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load Android capability registry at {ANDROID_REGISTRY_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


android_registry = _load_android_registry()

CONTRACT_ID = "uad.e11.fireos.collector"
CONTRACT_VERSION = "1.0.0"
COLLECTOR_VERSION = "e11-wp11-fireos-collector/1.0.0"
OBSERVATION_SCHEMA_VERSION = "1.0.0"
PINNED_PLATFORM_MATRIX_STATUS = "not-yet-verified"
PINNED_REFERENCE_CHECKED_AT = "2026-12-06"

#: Pinned official Amazon Fire OS & Android AOSP reference URLs (checked 2026-12-06 UTC).
REFERENCE_URLS = {
    "fireos_overview": "https://developer.amazon.com/docs/fire-tablets/fire-os-overview.html",
    "fireos_unsupported_apis": "https://developer.amazon.com/docs/fire-tablets/unsupported-android-apis.html",
    "firetv_device_specs": "https://developer.amazon.com/docs/fire-tv/device-specifications.html",
    "android_package_visibility": android_registry.REFERENCE_URLS["package_visibility"],
    "android_queries_element": android_registry.REFERENCE_URLS["queries_element"],
    "android_query_all_packages": android_registry.REFERENCE_URLS["query_all_packages"],
    "android_identifier_changes": android_registry.REFERENCE_URLS["identifier_changes"],
    "android_settings_secure": android_registry.REFERENCE_URLS["android_id"],
}

#: Documented Fire OS major version -> underlying AOSP Android API level mapping.
FIREOS_API_LEVEL_MAP: dict[int, dict[str, Any]] = {
    5: {
        "fireos_major": 5,
        "fireos_name": "Fire OS 5",
        "android_base": "Android 5.1",
        "api_level": 22,
        "support_state": "qualified_baseline",
    },
    6: {
        "fireos_major": 6,
        "fireos_name": "Fire OS 6",
        "android_base": "Android 7.1.2",
        "api_level": 25,
        "support_state": "qualified_baseline",
    },
    7: {
        "fireos_major": 7,
        "fireos_name": "Fire OS 7",
        "android_base": "Android 9",
        "api_level": 28,
        "support_state": "qualified_baseline",
    },
    8: {
        "fireos_major": 8,
        "fireos_name": "Fire OS 8",
        "android_base": "Android 11",
        "api_level": 30,
        "support_state": "qualified_baseline",
    },
}

#: Bounded table of qualified synthetic/reference Fire OS device models.
#: Models outside this bounded table remain explicitly ``unknown``.
QUALIFIED_FIRE_MODELS: dict[str, dict[str, Any]] = {
    "AFTT-SYNTH": {
        "marketing_name": "Fire TV Stick (synthetic-fos5-api22)",
        "device_class": "tv",
        "fireos_major": 5,
        "expected_api_level": 22,
        "supported_abis": ("armeabi-v7a",),
    },
    "KFFOWI-SYNTH": {
        "marketing_name": "Fire Tablet (synthetic-fos6-api25)",
        "device_class": "tablet",
        "fireos_major": 6,
        "expected_api_level": 25,
        "supported_abis": ("armeabi-v7a",),
    },
    "KFONWI-SYNTH": {
        "marketing_name": "Fire HD 8 (synthetic-gen10)",
        "device_class": "tablet",
        "fireos_major": 7,
        "expected_api_level": 28,
        "supported_abis": ("arm64-v8a", "armeabi-v7a"),
    },
    "KFTRWI-SYNTH": {
        "marketing_name": "Fire HD 10 (synthetic-gen11)",
        "device_class": "tablet",
        "fireos_major": 7,
        "expected_api_level": 28,
        "supported_abis": ("arm64-v8a",),
    },
    "KFRAWI-SYNTH": {
        "marketing_name": "Fire HD 8 (synthetic-gen12)",
        "device_class": "tablet",
        "fireos_major": 8,
        "expected_api_level": 30,
        "supported_abis": ("arm64-v8a", "armeabi-v7a"),
    },
    "KFSNWI-SYNTH": {
        "marketing_name": "Fire Max 11 (synthetic-gen13)",
        "device_class": "tablet",
        "fireos_major": 8,
        "expected_api_level": 30,
        "supported_abis": ("arm64-v8a",),
    },
}

#: Capabilities that depend on Google Mobile Services (GMS) / Google Play Services.
GOOGLE_SERVICE_CAPABILITIES = frozenset(
    {
        "google_play_services",
        "play_integrity_attestation",
        "play_install_referrer",
        "fcm_messaging",
        "gms_advertising_id",
        "play_managed_configurations",
    }
)

GMS_PACKAGE_IDENTIFIERS = frozenset(
    {
        "com.google.android.gms",
        "com.android.vending",
        "com.google.android.gsf",
    }
)

#: Passive Phase 1 control/write/compute violations (never exercised).
CONTROL_CAPABILITIES = frozenset(
    set(android_registry.CONTROL_CAPABILITIES)
    | {"adb_shell", "boinc_start", "fah_fold", "workload_execute", "compute_execute"}
)

#: User-data-only fields (unit serials, app-scoped IDs, tenant/device UUIDs).
USER_DATA_ONLY_FIELDS = frozenset(
    set(android_registry.USER_DATA_ONLY_CAPABILITIES)
    | {"device_id", "tenant_id", "source_id", "observation_id", "unit_serial"}
)

VALID_CAPABILITY_STATUSES = frozenset({"available", "restricted", "unsupported", "unknown"})
VALID_COLLECTION_STATUSES = frozenset({"degraded", "denied", "unsupported"})
VALID_ENROLLMENTS = frozenset({"none", "work_profile", "profile_owner", "device_owner"})

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

ALL_CAPABILITY_IDS = frozenset(set(android_registry.CAPABILITY_IDS) | GOOGLE_SERVICE_CAPABILITIES)


class FireOSContractError(ValueError):
    """Raised when a Fire OS input record or catalog projection violates the contract."""


class FireOSCatalogBoundaryError(FireOSContractError):
    """Raised when a user_data-only field attempts to enter a shared catalog."""


def _is_valid_int(value: Any, *, minimum: int = 1) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= minimum


def _validate_uuid(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise FireOSContractError(f"{field_name} must be a lowercase UUID string")
    return value


def _parse_utc_timestamp(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not _UTC_ISO_RE.fullmatch(value):
        raise FireOSContractError(f"{field_name} must be an ISO-8601 UTC timestamp ending in Z")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FireOSContractError(f"{field_name} is not a valid UTC timestamp: {value!r}") from exc


def _deterministic_uuid(namespace_seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://uad.example.invalid/fireos/{namespace_seed}"))


def _evidence(
    reason_code: str,
    api_level: int,
    *,
    fireos_major: int | None = None,
    detail: str | None = None,
    references: tuple[str, ...] = (),
) -> dict[str, Any]:
    entry: dict[str, Any] = {"reason_code": reason_code, "api_level": api_level}
    if fireos_major is not None:
        entry["fireos_major"] = fireos_major
    if detail:
        entry["detail"] = detail
    if references:
        entry["references"] = list(references)
    return entry


def qualify_fireos_device(
    *,
    manufacturer: str,
    model: str,
    fireos_major: int | None,
    api_level: int,
) -> dict[str, Any]:
    """Qualify a Fire OS device model and Fire OS API level without guessing.

    Returns an explicit qualification dictionary where unsupported or
    unrecognized Fire models remain ``unknown`` (never promoted via Android parity).
    """
    if not _is_valid_int(api_level, minimum=1):
        raise FireOSContractError(f"invalid api_level: {api_level!r}")

    if not isinstance(manufacturer, str) or manufacturer.strip().lower() != "amazon":
        return {
            "is_fireos_device": False,
            "model_qualification_status": "unknown",
            "hardware_profile_status": "unknown",
            "fireos_compatibility_status": "unsupported",
            "reason_code": "non_fireos_manufacturer",
            "fireos_profile": None,
            "model_profile": None,
            "inferred": False,
        }

    fireos_profile = FIREOS_API_LEVEL_MAP.get(fireos_major) if isinstance(fireos_major, int) and not isinstance(fireos_major, bool) else None
    if fireos_profile is None:
        return {
            "is_fireos_device": True,
            "model_qualification_status": "unknown",
            "hardware_profile_status": "unknown",
            "fireos_compatibility_status": "unknown",
            "reason_code": "unsupported_fireos_version",
            "fireos_profile": None,
            "model_profile": None,
            "inferred": False,
        }

    if api_level != fireos_profile["api_level"]:
        return {
            "is_fireos_device": True,
            "model_qualification_status": "unknown",
            "hardware_profile_status": "unknown",
            "fireos_compatibility_status": "unknown",
            "reason_code": "fireos_api_level_mismatch",
            "fireos_profile": None,
            "model_profile": None,
            "inferred": False,
        }

    model_key = model.strip() if isinstance(model, str) else ""
    model_profile = QUALIFIED_FIRE_MODELS.get(model_key)
    if model_profile is None:
        return {
            "is_fireos_device": True,
            "model_qualification_status": "unknown",
            "hardware_profile_status": "unknown",
            "fireos_compatibility_status": "unknown",
            "reason_code": "unsupported_fire_model",
            "fireos_profile": fireos_profile,
            "model_profile": None,
            "inferred": False,
        }

    if (
        model_profile["fireos_major"] != fireos_major
        or model_profile["expected_api_level"] != api_level
    ):
        return {
            "is_fireos_device": True,
            "model_qualification_status": "unknown",
            "hardware_profile_status": "unknown",
            "fireos_compatibility_status": "unknown",
            "reason_code": "fireos_model_api_mismatch",
            "fireos_profile": fireos_profile,
            "model_profile": None,
            "inferred": False,
        }

    return {
        "is_fireos_device": True,
        "model_qualification_status": "qualified_offline_synthetic",
        "hardware_profile_status": "qualified_offline_synthetic",
        "fireos_compatibility_status": "qualified_baseline",
        "reason_code": "qualified_fire_model_and_api_level",
        "fireos_profile": fireos_profile,
        "model_profile": model_profile,
        "inferred": False,
    }


def resolve_fireos_capability(
    capability_id: str,
    *,
    api_level: int,
    target_sdk: int,
    fireos_major: int | None = None,
    model_qualified: bool = True,
    google_services_present: bool = False,
    permissions: set[str] | tuple[str, ...] | list[str] = (),
    enrollment: str = "none",
) -> dict[str, Any]:
    """Resolve one capability for Fire OS with API-level and GMS-degradation evidence."""
    if not _is_valid_int(api_level, minimum=1):
        raise FireOSContractError(f"invalid api_level: {api_level!r}")
    if not _is_valid_int(target_sdk, minimum=1):
        raise FireOSContractError(f"invalid target_sdk: {target_sdk!r}")
    if enrollment not in VALID_ENROLLMENTS:
        raise FireOSContractError(f"unsupported enrollment: {enrollment!r}")

    if capability_id in CONTROL_CAPABILITIES:
        return {
            "capability_id": capability_id,
            "status": "unsupported",
            "degraded": False,
            "inferred": False,
            "evidence": _evidence(
                "passive_phase1_violation",
                api_level,
                fireos_major=fireos_major,
                detail="device-control/workload/config capabilities are forbidden in passive Phase 1",
            ),
        }

    if capability_id in GOOGLE_SERVICE_CAPABILITIES:
        if not google_services_present:
            return {
                "capability_id": capability_id,
                "status": "unsupported",
                "degraded": True,
                "inferred": False,
                "evidence": _evidence(
                    "google_services_unavailable",
                    api_level,
                    fireos_major=fireos_major,
                    detail="Google Mobile Services (GMS) absent on Fire OS; degrades cleanly without fabrication",
                    references=(
                        REFERENCE_URLS["fireos_overview"],
                        REFERENCE_URLS["fireos_unsupported_apis"],
                    ),
                ),
            }
        return {
            "capability_id": capability_id,
            "status": "unsupported",
            "degraded": True,
            "inferred": False,
            "evidence": _evidence(
                "fireos_gms_not_supported",
                api_level,
                fireos_major=fireos_major,
                detail="Fire OS does not ship official Google Mobile Services; unverified GMS claims are never promoted",
                references=(REFERENCE_URLS["fireos_unsupported_apis"],),
            ),
        }

    if capability_id not in ALL_CAPABILITY_IDS:
        return {
            "capability_id": capability_id,
            "status": "unsupported",
            "degraded": False,
            "inferred": False,
            "evidence": _evidence(
                "unknown_capability",
                api_level,
                fireos_major=fireos_major,
                detail="out-of-scope capability; nothing is inferred",
            ),
        }

    if not model_qualified and capability_id in ("package_visibility_queries", "package_visibility_query_all"):
        return {
            "capability_id": capability_id,
            "status": "unknown",
            "degraded": True,
            "inferred": False,
            "evidence": _evidence(
                "unsupported_fire_model_visibility_unknown",
                api_level,
                fireos_major=fireos_major,
                detail="package visibility guarantees remain unknown for unsupported Fire models",
                references=(REFERENCE_URLS["fireos_overview"],),
            ),
        }

    base = android_registry.resolve_capability(
        capability_id,
        api_level=api_level,
        target_sdk=target_sdk,
        permissions=permissions,
        enrollment=enrollment,
    )
    evidence = dict(base["evidence"])
    if fireos_major is not None:
        evidence["fireos_major"] = fireos_major

    # Translate Google Play policy reason on Fire OS where Play Store is absent.
    if (
        capability_id == "package_visibility_query_all"
        and evidence.get("reason_code") == "play_policy_requires_management"
    ):
        evidence["reason_code"] = "enterprise_management_required"
        evidence["detail"] = (
            "QUERY_ALL_PACKAGES on Fire OS requires approved Device/Profile Owner "
            "enterprise management (no Google Play policy surface exists)"
        )
        evidence["references"] = [
            REFERENCE_URLS["android_query_all_packages"],
            REFERENCE_URLS["fireos_unsupported_apis"],
        ]

    return {
        "capability_id": base["capability_id"],
        "status": base["status"],
        "degraded": False,
        "inferred": False,
        "evidence": evidence,
    }


def _sanitize_packages(
    raw_packages: Any,
    *,
    api_level: int,
    declared_queries: set[str],
    query_all_available: bool,
    model_qualified: bool,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Filter visible packages according to Fire OS API level and model qualification.

    Never infers uninstalled packages from visibility filters.
    """
    if raw_packages is None:
        raw_packages = []
    if not isinstance(raw_packages, list):
        raise FireOSContractError("installed_packages must be a list when provided")

    if not model_qualified:
        return [], {
            "status": "unknown",
            "visibility_limited": True,
            "undeclared_packages_visibility": "unknown",
            "cross_profile_visibility": "unknown",
            "reason_code": "unsupported_fire_model_visibility_unknown",
            "declared_query_count": len(declared_queries),
            "visible_package_count": 0,
        }

    visible: list[dict[str, Any]] = []
    hidden_count = 0
    for idx, item in enumerate(raw_packages):
        if not isinstance(item, Mapping):
            raise FireOSContractError(f"installed_packages[{idx}] must be an object")
        pkg_name = item.get("package_name")
        version_name = item.get("version_name")
        version_code = item.get("version_code")
        if not isinstance(pkg_name, str) or not pkg_name.strip():
            raise FireOSContractError(f"installed_packages[{idx}].package_name must be a non-empty string")
        if not isinstance(version_name, str) or not version_name:
            raise FireOSContractError(f"installed_packages[{idx}].version_name must be a non-empty string")
        if not _is_valid_int(version_code, minimum=1):
            raise FireOSContractError(f"installed_packages[{idx}].version_code must be an integer >= 1")
        if pkg_name in GMS_PACKAGE_IDENTIFIERS:
            continue

        is_visible = (
            api_level < android_registry.VISIBILITY_FILTER_API
            or query_all_available
            or pkg_name in declared_queries
        )
        if is_visible:
            visible.append(
                {
                    "package_name": pkg_name,
                    "version_name": version_name,
                    "version_code": version_code,
                    "visibility_source": (
                        "enterprise_query_all"
                        if query_all_available and api_level >= android_registry.VISIBILITY_FILTER_API
                        else ("legacy_full_visibility" if api_level < android_registry.VISIBILITY_FILTER_API else "manifest_queries")
                    ),
                }
            )
        else:
            hidden_count += 1

    if api_level < android_registry.VISIBILITY_FILTER_API:
        vis_status = "available_legacy"
        visibility_limited = True  # Cross-profile and OEM-protected packages remain unknown.
        reason_code = "legacy_full_visibility"
    elif query_all_available:
        vis_status = "available_enterprise_all"
        visibility_limited = False
        reason_code = "enterprise_exception"
    else:
        vis_status = "unknown"
        visibility_limited = True
        reason_code = "api30_filtered_package_visibility"

    return visible, {
        "status": vis_status,
        "visibility_limited": visibility_limited,
        "undeclared_packages_visibility": "unknown" if visibility_limited else "not_applicable",
        "cross_profile_visibility": "unknown",
        "reason_code": reason_code,
        "declared_query_count": len(declared_queries),
        "visible_package_count": len(visible),
        "unenumerated_package_count_known": False,
        "filtered_out_in_fixture_count": hidden_count,
    }


def qualify_and_collect_fireos_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Qualify a synthetic Fire OS record and produce user_data + observation envelope."""
    if not isinstance(record, Mapping):
        raise FireOSContractError("record must be a mapping")
    if record.get("synthetic") is not True:
        raise FireOSContractError("offline Fire OS collector requires synthetic: true")

    tenant_id = _validate_uuid(record.get("tenant_id"), "tenant_id")
    device_id = _validate_uuid(record.get("device_id"), "device_id")
    source_id = _validate_uuid(
        record.get("source_id") or _deterministic_uuid("source-fireos-collector"),
        "source_id",
    )
    observation_id = _validate_uuid(
        record.get("observation_id") or _deterministic_uuid(f"obs:{tenant_id}:{device_id}:{record.get('observed_at')}"),
        "observation_id",
    )

    observed_at_str = record.get("observed_at")
    ingested_at_str = record.get("ingested_at")
    observed_dt = _parse_utc_timestamp(observed_at_str, "observed_at")
    ingested_dt = _parse_utc_timestamp(ingested_at_str, "ingested_at")
    if observed_dt > ingested_dt:
        raise FireOSContractError("observed_at must be <= ingested_at")

    api_level = record.get("api_level")
    target_sdk = record.get("target_sdk")
    if not _is_valid_int(api_level, minimum=1):
        raise FireOSContractError(f"invalid api_level: {api_level!r}")
    if not _is_valid_int(target_sdk, minimum=1):
        raise FireOSContractError(f"invalid target_sdk: {target_sdk!r}")

    enrollment = record.get("enrollment", "none")
    if enrollment not in VALID_ENROLLMENTS:
        raise FireOSContractError(f"unsupported enrollment: {enrollment!r}")

    permissions_raw = record.get("permissions", ())
    if not isinstance(permissions_raw, (list, tuple, set)):
        raise FireOSContractError("permissions must be a list, tuple, or set")
    permissions = tuple(str(p) for p in permissions_raw)

    declared_queries_raw = record.get("declared_queries", ())
    if not isinstance(declared_queries_raw, (list, tuple, set)):
        raise FireOSContractError("declared_queries must be a list, tuple, or set")
    declared_queries = {str(q) for q in declared_queries_raw if str(q).strip()}

    consent_active = record.get("consent_active")
    if not isinstance(consent_active, bool):
        raise FireOSContractError("consent_active must be a boolean")

    google_services_present = record.get("google_services_present", False)
    if not isinstance(google_services_present, bool):
        raise FireOSContractError("google_services_present must be a boolean")

    build_input = record.get("build_fields", {})
    if not isinstance(build_input, Mapping):
        raise FireOSContractError("build_fields must be a mapping")

    manufacturer = str(build_input.get("build.MANUFACTURER", ""))
    model = str(build_input.get("build.MODEL", ""))
    fireos_major = record.get("fireos_major")

    requested_actions = record.get("requested_actions", ())
    if not isinstance(requested_actions, (list, tuple, set)):
        raise FireOSContractError("requested_actions must be a list, tuple, or set")

    # Enforce active consent before any collection.
    if not consent_active:
        return {
            "contract": CONTRACT_ID,
            "contract_version": CONTRACT_VERSION,
            "synthetic": True,
            "collection_status": "denied",
            "reason_code": "consent_revoked",
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
            "google_services_status": "unavailable" if not google_services_present else "unverified",
            "degraded_reasons": ["consent_revoked"],
            "qualification": None,
            "capabilities": {},
            "package_visibility": {
                "status": "unknown",
                "visibility_limited": True,
                "undeclared_packages_visibility": "unknown",
                "cross_profile_visibility": "unknown",
            },
            "user_data_record": None,
            "observation_envelope": None,
            "redacted_fields": [],
            "unverified_fields": ["all_fields_consent_revoked"],
        }

    qualification = qualify_fireos_device(
        manufacturer=manufacturer,
        model=model,
        fireos_major=fireos_major,
        api_level=api_level,
    )

    if not qualification["is_fireos_device"]:
        return {
            "contract": CONTRACT_ID,
            "contract_version": CONTRACT_VERSION,
            "synthetic": True,
            "collection_status": "unsupported",
            "reason_code": qualification["reason_code"],
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
            "google_services_status": "unavailable" if not google_services_present else "unverified",
            "degraded_reasons": [qualification["reason_code"]],
            "qualification": qualification,
            "capabilities": {},
            "package_visibility": {
                "status": "unknown",
                "visibility_limited": True,
                "undeclared_packages_visibility": "unknown",
                "cross_profile_visibility": "unknown",
            },
            "user_data_record": None,
            "observation_envelope": None,
            "redacted_fields": [],
            "unverified_fields": ["non_fireos_platform"],
        }

    model_qualified = qualification["model_qualification_status"] == "qualified_offline_synthetic"

    capabilities: dict[str, dict[str, Any]] = {}
    for cap_id in sorted(ALL_CAPABILITY_IDS):
        capabilities[cap_id] = resolve_fireos_capability(
            cap_id,
            api_level=api_level,
            target_sdk=target_sdk,
            fireos_major=fireos_major if isinstance(fireos_major, int) else None,
            model_qualified=model_qualified,
            google_services_present=google_services_present,
            permissions=permissions,
            enrollment=enrollment,
        )

    passive_refusals: list[dict[str, Any]] = []
    for action in requested_actions:
        action_str = str(action)
        passive_refusals.append(
            resolve_fireos_capability(
                action_str,
                api_level=api_level,
                target_sdk=target_sdk,
                fireos_major=fireos_major if isinstance(fireos_major, int) else None,
                model_qualified=model_qualified,
                google_services_present=google_services_present,
                permissions=permissions,
                enrollment=enrollment,
            )
        )

    # Extract build fields according to API-level availability; never fabricate absent fields.
    retained_build_fields: dict[str, Any] = {}
    for field_id in sorted(android_registry.BUILD_FIELDS):
        if capabilities[field_id]["status"] == "available" and field_id in build_input:
            retained_build_fields[field_id] = build_input[field_id]

    # Restricted identifiers stay in user_data only when available; omitted and flagged when denied.
    identifiers_input = record.get("identifiers", {})
    if not isinstance(identifiers_input, Mapping):
        raise FireOSContractError("identifiers must be a mapping when provided")

    enrollment_uuid = str(
        identifiers_input.get("enrollment_uuid")
        or _deterministic_uuid(f"enroll:{tenant_id}:{device_id}")
    )
    user_identifiers: dict[str, Any] = {"enrollment_uuid": enrollment_uuid}
    redacted_fields: list[str] = []
    omitted_restricted_fields: list[str] = []

    if capabilities["android_id"]["status"] == "available" and "android_id" in identifiers_input:
        user_identifiers["android_id"] = str(identifiers_input["android_id"])

    for restricted_key in ("build_serial", "imei", "mac_address"):
        if capabilities[restricted_key]["status"] == "available" and restricted_key in identifiers_input:
            user_identifiers[restricted_key] = str(identifiers_input[restricted_key])
        else:
            omitted_restricted_fields.append(restricted_key)
            if restricted_key in identifiers_input:
                redacted_fields.append(restricted_key)

    query_all_available = capabilities["package_visibility_query_all"]["status"] == "available"
    visible_packages, package_visibility = _sanitize_packages(
        record.get("installed_packages"),
        api_level=api_level,
        declared_queries=declared_queries,
        query_all_available=query_all_available,
        model_qualified=model_qualified,
    )

    degraded_reasons: list[str] = []
    if not google_services_present:
        degraded_reasons.append("google_services_unavailable")
    else:
        degraded_reasons.append("fireos_gms_not_supported")
    if not model_qualified:
        degraded_reasons.append(qualification["reason_code"])
    if package_visibility["status"] == "unknown":
        degraded_reasons.append(package_visibility["reason_code"])
    if passive_refusals:
        degraded_reasons.append("passive_phase1_control_refused")

    unverified_fields: list[str] = [
        "native_fireos_hardware_lab_verification",
        *sorted(GOOGLE_SERVICE_CAPABILITIES),
    ]
    if not model_qualified:
        unverified_fields.extend(["fire_model_qualification", "hardware_profile", "package_visibility"])
    elif package_visibility["visibility_limited"]:
        unverified_fields.append("undeclared_or_cross_profile_packages")

    # Sanitized raw_value preserves source lineage while redacting denied/sensitive identifiers.
    sanitized_identifiers = {
        k: ("[REDACTED-SYNTHETIC]" if k in redacted_fields else v)
        for k, v in identifiers_input.items()
    }
    raw_value = {
        "fireos_major": fireos_major,
        "api_level": api_level,
        "target_sdk": target_sdk,
        "enrollment": enrollment,
        "google_services_present": google_services_present,
        "build_fields": dict(build_input),
        "identifiers": sanitized_identifiers,
        "declared_queries": sorted(declared_queries),
        "visible_package_names": [p["package_name"] for p in visible_packages],
    }

    digest = hashlib.sha256(
        f"{tenant_id}:{device_id}:{fireos_major}:{api_level}:{observed_at_str}".encode("utf-8")
    ).hexdigest()[:16]
    source_record_id = f"fireos:fos{fireos_major if fireos_major is not None else 'unknown'}:api{api_level}:{digest}"

    normalized_value = {
        "platform": "Amazon Fire OS",
        "fireos_major": fireos_major,
        "api_level": api_level,
        "target_sdk": target_sdk,
        "model_qualification_status": qualification["model_qualification_status"],
        "google_services_status": "unavailable" if not google_services_present else "unverified",
        "package_visibility": package_visibility,
        "available_capabilities": sorted(
            cid for cid, res in capabilities.items() if res["status"] == "available"
        ),
        "degraded_capabilities": sorted(
            cid for cid, res in capabilities.items() if res.get("degraded")
        ),
        "unknown_capabilities": sorted(
            cid for cid, res in capabilities.items() if res["status"] == "unknown"
        ),
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
    }

    quality_state = "unknown" if not model_qualified else "partial"
    observation_envelope = {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at_str,
        "ingested_at": ingested_at_str,
        "collector_version": COLLECTOR_VERSION,
        "schema_version": OBSERVATION_SCHEMA_VERSION,
        "raw_value": raw_value,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": list(dict.fromkeys(degraded_reasons)),
        },
    }

    user_data_record = {
        "collection": "user_data",
        "tenant_id": tenant_id,
        "device_id": device_id,
        "identifiers": user_identifiers,
        "omitted_restricted_fields": omitted_restricted_fields,
        "redacted_fields": sorted(redacted_fields),
        "build_fields": retained_build_fields,
        "visible_packages": visible_packages,
        "package_visibility": package_visibility,
        "passive_refusals": passive_refusals,
    }

    return {
        "contract": CONTRACT_ID,
        "contract_version": CONTRACT_VERSION,
        "synthetic": True,
        "collection_status": "degraded",
        "reason_code": qualification["reason_code"] if not model_qualified else "google_services_unavailable",
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "google_services_status": "unavailable" if not google_services_present else "unverified",
        "degraded_reasons": list(dict.fromkeys(degraded_reasons)),
        "qualification": qualification,
        "capabilities": capabilities,
        "package_visibility": package_visibility,
        "user_data_record": user_data_record,
        "observation_envelope": observation_envelope,
        "redacted_fields": sorted(redacted_fields),
        "unverified_fields": list(dict.fromkeys(unverified_fields)),
    }


def _assert_no_user_data_fields(payload: Mapping[str, Any], target_catalog: str) -> None:
    for key in payload:
        if key in USER_DATA_ONLY_FIELDS:
            raise FireOSCatalogBoundaryError(
                f"user_data-only field {key!r} is forbidden in {target_catalog}"
            )


def catalog_projection(collected: Mapping[str, Any]) -> dict[str, Any]:
    """Project only catalog-safe product & software attributes for shared catalogs.

    Strictly rejects any ``user_data_only`` fields from ``hardware_catalog``
    and ``software_catalog``. Unsupported Fire models keep ``model`` and
    hardware traits explicitly ``unknown`` with ``catalog_id: None``.
    """
    user_record = collected.get("user_data_record")
    qualification = collected.get("qualification") or {}
    if not isinstance(user_record, Mapping):
        return {
            "hardware_catalog": None,
            "software_catalog": [],
            "rejected_user_data_fields": sorted(USER_DATA_ONLY_FIELDS),
        }

    model_qualified = qualification.get("model_qualification_status") == "qualified_offline_synthetic"
    build_fields = user_record.get("build_fields", {})
    fireos_profile = qualification.get("fireos_profile") or {}
    model_profile = qualification.get("model_profile") or {}

    if model_qualified:
        hardware_entry: dict[str, Any] = {
            "collection": "hardware_catalog",
            "manufacturer": build_fields.get("build.MANUFACTURER", "Amazon"),
            "model": build_fields.get("build.MODEL"),
            "marketing_name": model_profile.get("marketing_name"),
            "device_class": model_profile.get("device_class"),
            "hardware": build_fields.get("build.HARDWARE"),
            "supported_abis": list(build_fields.get("build.SUPPORTED_ABIS", model_profile.get("supported_abis", ()))),
            "fireos_name": fireos_profile.get("fireos_name"),
            "android_base": fireos_profile.get("android_base"),
            "api_level": fireos_profile.get("api_level"),
            "model_qualification_status": "qualified_offline_synthetic",
            "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
            "catalog_id": None,
            "match_confidence": None,
        }
    else:
        hardware_entry = {
            "collection": "hardware_catalog",
            "manufacturer": build_fields.get("build.MANUFACTURER", "Amazon"),
            "model": "unknown",
            "marketing_name": "unknown",
            "device_class": "unknown",
            "hardware": "unknown",
            "supported_abis": [],
            "fireos_name": fireos_profile.get("fireos_name") if fireos_profile else "unknown",
            "android_base": fireos_profile.get("android_base") if fireos_profile else "unknown",
            "api_level": collected.get("observation_envelope", {}).get("normalized_value", {}).get("api_level"),
            "model_qualification_status": "unknown",
            "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
            "catalog_id": None,
            "match_confidence": None,
        }

    _assert_no_user_data_fields(hardware_entry, "hardware_catalog")

    software_entries: list[dict[str, Any]] = []
    for pkg in user_record.get("visible_packages", ()):
        sw_entry = {
            "collection": "software_catalog",
            "package_name": pkg["package_name"],
            "version_name": pkg["version_name"],
            "version_code": pkg["version_code"],
            "platform": "Amazon Fire OS",
            "catalog_id": None,
            "match_confidence": None,
        }
        _assert_no_user_data_fields(sw_entry, "software_catalog")
        software_entries.append(sw_entry)

    return {
        "hardware_catalog": hardware_entry,
        "software_catalog": software_entries,
        "rejected_user_data_fields": sorted(USER_DATA_ONLY_FIELDS),
    }


def validate_catalog_candidate(record: Mapping[str, Any], *, target_catalog: str) -> None:
    """Explicit guard that rejects any user_data-only identifier in a catalog payload."""
    if target_catalog not in ("hardware_catalog", "software_catalog"):
        raise FireOSContractError(f"invalid target_catalog: {target_catalog!r}")
    if not isinstance(record, Mapping):
        raise FireOSContractError("catalog candidate must be a mapping")
    _assert_no_user_data_fields(record, target_catalog)
