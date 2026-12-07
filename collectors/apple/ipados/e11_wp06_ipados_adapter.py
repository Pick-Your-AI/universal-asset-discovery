"""Apple iPadOS capability & trait mapper (UAD-E11-WP06-T01, #777).

Stdlib only (Python 3.12+). 100% offline. Maps permitted iPadOS traits into
the shared Apple envelope without equating iPad and iPhone capabilities,
without guessing hardware revisions, and without desktop-style app enumeration.

Reuses ``collectors/apple/mdm/apple_mdm_policy.py`` and
``collectors/apple/mdm/apple_mdm.py`` for MDM inventory surfaces while adding
iPadOS-specific platform isolation, capability profile freshness/unknown-model
handling, and app-scoped trait boundaries.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from types import ModuleType
from typing import Any


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a sibling/repo module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[2]
_MDM_DIR = _ROOT / "collectors" / "apple" / "mdm"

ipados_policy = _load_module(
    "e11_wp06_ipados_policy", _HERE / "e11_wp06_ipados_policy.py"
)
apple_mdm_policy = _load_module(
    "apple_mdm_policy", _MDM_DIR / "apple_mdm_policy.py"
)
apple_mdm = _load_module("apple_mdm", _MDM_DIR / "apple_mdm.py")

SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "1.0.0"
SOURCE = "apple_ipados"

STATUS_COMPLETE = "complete"
STATUS_PARTIAL = "partial"
STATUS_DENIED = "denied"
STATUS_DEFERRED = "deferred"
STATUS_UNSUPPORTED = "unsupported"
STATUS_MALFORMED = "malformed"
STATUSES = frozenset(
    {
        STATUS_COMPLETE,
        STATUS_PARTIAL,
        STATUS_DENIED,
        STATUS_DEFERRED,
        STATUS_UNSUPPORTED,
        STATUS_MALFORMED,
    }
)

REASON_UNSUPPORTED_OS_IOS = "unsupported_os_family_ios"
REASON_UNSUPPORTED_OS_OTHER = "unsupported_os_family_non_ipados"
REASON_IOS_IN_IPADOS = "platform_family_mismatch_ios_in_ipados"
REASON_NON_IPADOS_IN_IPADOS = "platform_family_mismatch_non_ipados"
REASON_DESKTOP_APP_ENUM = "desktop_app_enumeration_unsupported"
REASON_MDM_REQUIRED_FOR_SURFACE = "mdm_enrollment_required_for_surface"
REASON_MDM_REQUIRED_FOR_APP_LIST = "mdm_enrollment_required_for_app_list"
REASON_STALE_PROFILE = "stale_capability_profile"
REASON_UNKNOWN_MODEL = "unknown_ipados_model"
REASON_SHARED_IPAD_REQUIRES_SUPERVISED = "shared_ipad_requires_supervised"
REASON_GUESSED_REVISION_FORBIDDEN = "guessed_hardware_revision_forbidden"
REASON_PAYLOAD_NOT_OBJECT = "payload_not_an_object"
REASON_MISSING_APP_SCOPED_TRAITS = "missing_app_scoped_traits"

REQUIRED_FIXTURE_CATEGORIES = frozenset(
    {
        "ipados_supervised",
        "ipados_byod",
        "ipados_unmanaged",
        "ios_mismatch",
        "stale_profile",
        "unknown_model",
        "unsupported_desktop_enum",
        "denied_or_malformed",
    }
)
ALLOWED_TAGS = frozenset(
    {
        *REQUIRED_FIXTURE_CATEGORIES,
        "redacted",
        "pagination",
        "cellular",
        "wifi_only",
        "shared_ipad",
        "apple_silicon",
        "device_control_refused",
    }
)

FIXTURE_FIELDS = frozenset(
    {"synthetic", "contract", "description", "apple_ipados", "base_scope", "cases"}
)
META_FIELDS = frozenset(
    {
        "documentation_read_at",
        "platform_matrix_status",
        "profile_id",
        "profile_version",
        "pinned_at",
    }
)
CASE_FIELDS = frozenset({"id", "surface", "scope", "payload", "expected", "tags"})
CASE_OPTIONAL_FIELDS = frozenset({"profile_override", "notes"})
EXPECTED_FIELDS = frozenset(
    {
        "status",
        "os_family",
        "device_class",
        "enrollment_mode",
        "capability_profile_status",
        "hardware_revision",
        "hardware_revision_guessed",
        "desktop_app_enumeration_supported",
        "app_enumeration_scope",
        "partial_reasons",
        "redacted_fields",
        "user_data_fields",
    }
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_VERSION_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")


class IpadosContractError(ValueError):
    """Raised when an iPadOS scope, payload, profile, or fixture violates the contract."""


def _parse_utc(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise IpadosContractError(
            f"{field_name} must be an ISO-8601 UTC timestamp ending in Z"
        )
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IpadosContractError(f"{field_name} is not a valid timestamp") from exc
    return parsed.astimezone(timezone.utc)


def _parse_version_tuple(version: Any) -> tuple[int, ...] | None:
    if not isinstance(version, str) or not version.strip():
        return None
    match = _VERSION_RE.match(version.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.groups() if part is not None)


def _canonical_sha256(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _user_data_paths(value: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, (Mapping, list, tuple)):
                paths.extend(_user_data_paths(item, path))
            elif ipados_policy.catalog_admission(path) == "user_data_only":
                paths.append(path)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            paths.extend(_user_data_paths(item, f"{prefix}[{index}]"))
    return paths


@dataclass(frozen=True)
class IpadosScope:
    """Retained scope on every shared Apple iPadOS envelope."""

    tenant_id: str
    device_id: str
    os_family: str
    enrollment_mode: str
    surface: str
    queried_at: str
    evaluated_at: str | None = None
    managed_apps_only: bool | None = None
    pagination: apple_mdm.Pagination | None = None
    allow_guessed_revision: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not _UUID_RE.fullmatch(self.tenant_id):
            raise IpadosContractError("tenant_id must be a lowercase UUID")
        if not isinstance(self.device_id, str) or not _UUID_RE.fullmatch(self.device_id):
            raise IpadosContractError("device_id must be a lowercase UUID")
        allowed_families = {
            *ipados_policy.SUPPORTED_OS_FAMILIES,
            *ipados_policy.REJECTED_OS_FAMILIES,
        }
        if self.os_family not in allowed_families:
            raise IpadosContractError(f"invalid os_family {self.os_family!r}")
        if self.enrollment_mode not in {
            *ipados_policy.ENROLLMENT_MODES,
            ipados_policy.UNKNOWN_ENROLLMENT,
        }:
            raise IpadosContractError(
                f"unsupported enrollment_mode {self.enrollment_mode!r}"
            )
        if not isinstance(self.surface, str) or not self.surface.strip():
            raise IpadosContractError("surface must be a non-empty string")
        _parse_utc(self.queried_at, "queried_at")
        effective_eval = (
            self.queried_at if self.evaluated_at is None else self.evaluated_at
        )
        _parse_utc(effective_eval, "evaluated_at")
        object.__setattr__(self, "evaluated_at", effective_eval)
        if self.managed_apps_only is not None and not isinstance(
            self.managed_apps_only, bool
        ):
            raise IpadosContractError("managed_apps_only must be null or a boolean")
        if self.pagination is not None and not isinstance(
            self.pagination, apple_mdm.Pagination
        ):
            raise IpadosContractError("pagination must be null or a Pagination")
        if self.allow_guessed_revision is not False:
            raise IpadosContractError(REASON_GUESSED_REVISION_FORBIDDEN)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "os_family": self.os_family,
            "device_class": ipados_policy.DEVICE_CLASS_IPAD
            if self.os_family == ipados_policy.OS_FAMILY_IPADOS
            else None,
            "enrollment_mode": self.enrollment_mode,
            "surface": self.surface,
            "queried_at": self.queried_at,
            "evaluated_at": self.evaluated_at,
            "managed_apps_only": self.managed_apps_only,
            "pagination": self.pagination.to_dict()
            if self.pagination is not None
            else None,
        }


@dataclass(frozen=True)
class IpadosInventoryRecord:
    """Shared Apple envelope retaining iPadOS family, enrollment scope, and lineage."""

    scope: IpadosScope
    status: str
    os_family: str
    device_class: str
    partial_reasons: tuple[str, ...]
    capability_profile: Mapping[str, Any]
    permitted_traits: Mapping[str, Any]
    device_information: Mapping[str, Any]
    installed_applications: tuple[Mapping[str, Any], ...] | None
    security_info: Mapping[str, Any]
    enrollment_identifiers: Mapping[str, Any]
    app_scoped_traits: Mapping[str, Any]
    errors: tuple[Mapping[str, Any], ...]
    redacted_fields: tuple[str, ...]
    user_data_fields: tuple[str, ...]
    source_record_id: str
    raw_payload_sha256: str
    app_enumeration_scope: str
    desktop_app_enumeration_supported: bool = False
    installed_applications_complete: bool = False
    hardware_revision: str = "unknown"
    hardware_revision_guessed: bool = False
    passive_discovery_only: bool = True
    zero_device_control_commands: bool = True
    compute_opt_in_granted: bool = False
    platform_matrix_status: str = ipados_policy.PLATFORM_MATRIX_STATUS

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": SOURCE,
            "source_record_id": self.source_record_id,
            "schema_version": SCHEMA_VERSION,
            "collector_version": COLLECTOR_VERSION,
            "collection": "user_data",
            "os_family": self.os_family,
            "device_class": self.device_class,
            "enrollment_scope": self.scope.to_dict(),
            "status": self.status,
            "partial_reasons": list(self.partial_reasons),
            "capability_profile": dict(self.capability_profile),
            "permitted_traits": dict(self.permitted_traits),
            "device_information": dict(self.device_information),
            "installed_applications": (
                [dict(app) for app in self.installed_applications]
                if self.installed_applications is not None
                else None
            ),
            "security_info": dict(self.security_info),
            "enrollment_identifiers": dict(self.enrollment_identifiers),
            "app_scoped_traits": dict(self.app_scoped_traits),
            "errors": [dict(err) for err in self.errors],
            "user_data_fields": list(self.user_data_fields),
            "redacted_fields": list(self.redacted_fields),
            "hardware_revision": self.hardware_revision,
            "hardware_revision_guessed": self.hardware_revision_guessed,
            "desktop_app_enumeration_supported": self.desktop_app_enumeration_supported,
            "app_enumeration_scope": self.app_enumeration_scope,
            "installed_applications_complete": self.installed_applications_complete,
            "raw_payload_sha256": self.raw_payload_sha256,
            "passive_discovery_only": self.passive_discovery_only,
            "zero_device_control_commands": self.zero_device_control_commands,
            "compute_opt_in_granted": self.compute_opt_in_granted,
            "platform_matrix_status": self.platform_matrix_status,
        }


def evaluate_capability_profile(
    model_name: str | None,
    os_version: str | None,
    evaluated_at: str,
    *,
    profile: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate pinned iPadOS model & freshness without guessing unknown or stale traits."""
    active_profile = profile or ipados_policy.PINNED_CAPABILITY_PROFILE
    pinned_at = str(active_profile["pinned_at"])
    max_age_days = int(active_profile["max_age_days"])
    pinned_ceiling = tuple(active_profile["pinned_os_ceiling"])
    models: Mapping[str, Any] = active_profile["models"]

    pinned_dt = _parse_utc(pinned_at, "profile.pinned_at")
    eval_dt = _parse_utc(evaluated_at, "evaluated_at")
    stale_by_age = eval_dt > pinned_dt + timedelta(days=max_age_days) or eval_dt < pinned_dt

    parsed_os = _parse_version_tuple(os_version)
    stale_by_os = (
        parsed_os is not None and parsed_os[: len(pinned_ceiling)] > pinned_ceiling
    )
    stale_override = bool(active_profile.get("stale_override", False))
    is_stale = stale_by_age or stale_by_os or stale_override

    stale_reasons: list[str] = []
    if stale_by_age:
        stale_reasons.append("profile_age_exceeded")
    if stale_by_os:
        stale_reasons.append("os_version_exceeds_pinned_ceiling")
    if stale_override:
        stale_reasons.append("profile_marked_stale")

    normalized_model = model_name.strip() if isinstance(model_name, str) else ""
    model_entry = models.get(normalized_model) if normalized_model else None
    model_matched = isinstance(model_entry, Mapping)

    if is_stale and not model_matched:
        status = "stale_and_unknown_model"
    elif is_stale:
        status = "stale"
    elif not model_matched:
        status = "unknown_model"
    else:
        status = "fresh"

    unverified_fields = (
        sorted(
            {
                "soc_family",
                "is_apple_silicon",
                "cellular_capable",
                "supports_shared_ipad_supervised",
                "supports_stage_manager",
                "supports_apple_pencil",
                "hardware_revision",
            }
        )
        if status != "fresh"
        else ["hardware_revision"]
    )
    traits = (
        {
            k: v
            for k, v in sorted(model_entry.items())
            if k != "hardware_revision"
        }
        if status == "fresh" and isinstance(model_entry, Mapping)
        else {}
    )

    return {
        "profile_id": str(active_profile["profile_id"]),
        "profile_version": str(active_profile["profile_version"]),
        "pinned_at": pinned_at,
        "max_age_days": max_age_days,
        "evaluated_at": evaluated_at,
        "status": status,
        "is_stale": is_stale,
        "stale_reasons": stale_reasons,
        "model_matched": model_matched,
        "traits_verified": status == "fresh",
        "traits": traits,
        "unverified_fields": unverified_fields,
        "hardware_revision": "unknown",
    }


def _detect_platform_mismatch(
    *,
    model_candidates: tuple[str | None, ...],
    system_name: str | None = None,
    idiom: str | None = None,
) -> str | None:
    if isinstance(system_name, str) and system_name.strip().lower() == "ios":
        return REASON_IOS_IN_IPADOS
    if isinstance(idiom, str) and idiom.strip().lower() == "phone":
        return REASON_IOS_IN_IPADOS
    if isinstance(system_name, str) and system_name.strip().lower() in {
        "macos",
        "mac os x",
        "tvos",
        "watchos",
        "visionos",
    }:
        return REASON_NON_IPADOS_IN_IPADOS
    for candidate in model_candidates:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        text = candidate.strip()
        lower = text.lower()
        if lower.startswith("iphone") or lower == "iphone":
            return REASON_IOS_IN_IPADOS
        if lower.startswith(("mac", "imac")) or "macbook" in lower:
            return REASON_NON_IPADOS_IN_IPADOS
    return None


def _build_record(
    scope: IpadosScope,
    payload: Any,
    *,
    status: str,
    partial_reasons: tuple[str, ...] = (),
    capability_profile: Mapping[str, Any] | None = None,
    permitted_traits: Mapping[str, Any] | None = None,
    device_information: Mapping[str, Any] | None = None,
    installed_applications: tuple[Mapping[str, Any], ...] | None = None,
    security_info: Mapping[str, Any] | None = None,
    enrollment_identifiers: Mapping[str, Any] | None = None,
    app_scoped_traits: Mapping[str, Any] | None = None,
    errors: tuple[Mapping[str, Any], ...] = (),
    redacted_fields: set[str] | tuple[str, ...] = (),
    app_enumeration_scope: str = "none",
    installed_applications_complete: bool = False,
) -> IpadosInventoryRecord:
    if status not in STATUSES:
        raise IpadosContractError(f"unknown status {status!r}")
    digest = _canonical_sha256(payload)
    default_profile = {
        "profile_id": ipados_policy.PINNED_CAPABILITY_PROFILE["profile_id"],
        "profile_version": ipados_policy.PINNED_CAPABILITY_PROFILE["profile_version"],
        "pinned_at": ipados_policy.PINNED_CAPABILITY_PROFILE["pinned_at"],
        "max_age_days": ipados_policy.PINNED_CAPABILITY_PROFILE["max_age_days"],
        "evaluated_at": scope.evaluated_at,
        "status": "not_applicable",
        "is_stale": False,
        "stale_reasons": [],
        "model_matched": False,
        "traits_verified": False,
        "traits": {},
        "unverified_fields": ["hardware_revision"],
        "hardware_revision": "unknown",
    }
    provisional = {
        "enrollment_scope": {
            "tenant_id": scope.tenant_id,
            "device_id": scope.device_id,
        },
        "device_information": dict(device_information or {}),
        "installed_applications": list(installed_applications or ()),
        "security_info": dict(security_info or {}),
        "enrollment_identifiers": dict(enrollment_identifiers or {}),
        "app_scoped_traits": dict(app_scoped_traits or {}),
    }
    return IpadosInventoryRecord(
        scope=scope,
        status=status,
        os_family=ipados_policy.OS_FAMILY_IPADOS,
        device_class=ipados_policy.DEVICE_CLASS_IPAD,
        partial_reasons=tuple(partial_reasons),
        capability_profile=dict(capability_profile or default_profile),
        permitted_traits=dict(permitted_traits or {}),
        device_information=dict(device_information or {}),
        installed_applications=installed_applications,
        security_info=dict(security_info or {}),
        enrollment_identifiers=dict(enrollment_identifiers or {}),
        app_scoped_traits=dict(app_scoped_traits or {}),
        errors=tuple(errors),
        redacted_fields=tuple(sorted(set(redacted_fields))),
        user_data_fields=tuple(sorted(_user_data_paths(provisional))),
        source_record_id=f"apple-ipados:{scope.surface}:{digest[:16]}",
        raw_payload_sha256=digest,
        app_enumeration_scope=app_enumeration_scope,
        desktop_app_enumeration_supported=False,
        installed_applications_complete=installed_applications_complete,
        hardware_revision="unknown",
        hardware_revision_guessed=False,
    )


def _derive_permitted_traits(
    *,
    scope: IpadosScope,
    device_info: Mapping[str, Any],
    profile_eval: Mapping[str, Any],
    shared_ipad_rejected: bool,
) -> dict[str, Any]:
    profile_traits = profile_eval.get("traits", {})
    cellular_state = "not_observed"
    if scope.enrollment_mode == ipados_policy.BYOD_USER_ENROLLMENT:
        cellular_state = "withheld_byod"
    elif "IMEI" in device_info or "MEID" in device_info:
        cellular_state = "observed_supervised_user_data"
    elif profile_eval.get("traits_verified") and profile_traits.get("cellular_capable") is False:
        cellular_state = "not_applicable_wifi_only"

    if shared_ipad_rejected or scope.enrollment_mode == ipados_policy.BYOD_USER_ENROLLMENT:
        shared_ipad: Any = "not_applicable_byod"
    elif "IsMultiUser" in device_info:
        shared_ipad = bool(device_info["IsMultiUser"])
    elif scope.enrollment_mode == ipados_policy.UNMANAGED_APP_SCOPED:
        shared_ipad = "not_observable_unmanaged"
    else:
        shared_ipad = "unknown"

    apple_silicon: Any = (
        bool(device_info["IsAppleSilicon"])
        if "IsAppleSilicon" in device_info
        else (
            profile_traits["is_apple_silicon"]
            if profile_eval.get("traits_verified") and "is_apple_silicon" in profile_traits
            else "unknown"
        )
    )
    stage_manager: Any = (
        profile_traits["supports_stage_manager"]
        if profile_eval.get("traits_verified") and "supports_stage_manager" in profile_traits
        else "unknown"
    )
    apple_pencil: Any = (
        profile_traits["supports_apple_pencil"]
        if profile_eval.get("traits_verified") and "supports_apple_pencil" in profile_traits
        else "unknown"
    )

    return {
        "os_family": ipados_policy.OS_FAMILY_IPADOS,
        "device_class": ipados_policy.DEVICE_CLASS_IPAD,
        "shared_ipad_multi_user": shared_ipad,
        "cellular_telemetry_state": cellular_state,
        "is_apple_silicon": apple_silicon,
        "stage_manager_documented": stage_manager,
        "apple_pencil_documented": apple_pencil,
        "hardware_revision": "unknown",
        "desktop_app_enumeration": False,
    }


def _handle_app_scoped_traits(
    payload: Any,
    scope: IpadosScope,
    *,
    profile: Mapping[str, Any] | None,
) -> IpadosInventoryRecord:
    if not isinstance(payload, Mapping):
        return _build_record(
            scope,
            payload,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_PAYLOAD_NOT_OBJECT,),
            app_enumeration_scope="app_scoped_self_only",
        )
    raw_traits = payload.get("AppScopedDeviceTraits")
    if not isinstance(raw_traits, Mapping):
        return _build_record(
            scope,
            payload,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_MISSING_APP_SCOPED_TRAITS,),
            app_enumeration_scope="app_scoped_self_only",
        )

    mismatch = _detect_platform_mismatch(
        model_candidates=(
            raw_traits.get("modelIdentifier"),
            raw_traits.get("model"),
            raw_traits.get("localizedModel"),
        ),
        system_name=raw_traits.get("systemName"),
        idiom=raw_traits.get("userInterfaceIdiom"),
    )
    if mismatch is not None:
        return _build_record(
            scope,
            payload,
            status=STATUS_MALFORMED,
            partial_reasons=(mismatch,),
            app_enumeration_scope="none",
        )

    retained = {
        key: raw_traits[key]
        for key in sorted(raw_traits)
        if key in ipados_policy.APP_SCOPED_TRAITS_RETAINED
    }
    dropped = {str(key) for key in raw_traits if key not in ipados_policy.APP_SCOPED_TRAITS_RETAINED}
    profile_eval = evaluate_capability_profile(
        retained.get("modelIdentifier"),
        retained.get("systemVersion"),
        scope.evaluated_at or scope.queried_at,
        profile=profile,
    )
    reasons: list[str] = []
    if profile_eval["is_stale"]:
        reasons.append(REASON_STALE_PROFILE)
    if not profile_eval["model_matched"]:
        reasons.append(REASON_UNKNOWN_MODEL)

    permitted = _derive_permitted_traits(
        scope=scope,
        device_info={},
        profile_eval=profile_eval,
        shared_ipad_rejected=False,
    )
    return _build_record(
        scope,
        payload,
        status=STATUS_PARTIAL if reasons else STATUS_COMPLETE,
        partial_reasons=tuple(reasons),
        capability_profile=profile_eval,
        permitted_traits=permitted,
        installed_applications=None,
        app_scoped_traits=retained,
        redacted_fields=dropped,
        app_enumeration_scope="app_scoped_self_only",
        installed_applications_complete=False,
    )


def collect_ipados_record(
    payload: Any,
    scope: IpadosScope,
    *,
    profile: Mapping[str, Any] | None = None,
) -> IpadosInventoryRecord:
    """Map one recorded offline payload into the shared Apple iPadOS envelope."""
    if not isinstance(scope, IpadosScope):
        raise IpadosContractError("scope must be an IpadosScope")

    if scope.os_family == ipados_policy.OS_FAMILY_IOS:
        return _build_record(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_UNSUPPORTED_OS_IOS,),
        )
    if scope.os_family != ipados_policy.OS_FAMILY_IPADOS:
        return _build_record(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_UNSUPPORTED_OS_OTHER,),
        )

    surface_kind = ipados_policy.classify_surface(scope.surface)
    if surface_kind == "desktop_enum":
        return _build_record(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_DESKTOP_APP_ENUM,),
        )
    if surface_kind != "permitted":
        return _build_record(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(apple_mdm.REASON_DEVICE_CONTROL,),
        )

    if scope.enrollment_mode == ipados_policy.UNKNOWN_ENROLLMENT:
        return _build_record(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(apple_mdm.REASON_UNSUPPORTED_ENROLLMENT,),
        )

    if scope.surface == ipados_policy.APP_SCOPED_SURFACE:
        return _handle_app_scoped_traits(payload, scope, profile=profile)

    if scope.enrollment_mode == ipados_policy.UNMANAGED_APP_SCOPED:
        reason = (
            REASON_MDM_REQUIRED_FOR_APP_LIST
            if scope.surface == "InstalledApplicationList"
            else REASON_MDM_REQUIRED_FOR_SURFACE
        )
        return _build_record(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(reason,),
            app_enumeration_scope="app_scoped_self_only",
        )

    mdm_scope = apple_mdm.QueryScope(
        tenant_id=scope.tenant_id,
        device_id=scope.device_id,
        enrollment_mode=scope.enrollment_mode,
        command=scope.surface,
        queried_at=scope.queried_at,
        managed_apps_only=scope.managed_apps_only,
        pagination=scope.pagination,
    )
    parsed = apple_mdm.parse_inventory_response(payload, mdm_scope)

    if parsed.status in {STATUS_DENIED, STATUS_DEFERRED, STATUS_UNSUPPORTED, STATUS_MALFORMED}:
        return _build_record(
            scope,
            payload,
            status=parsed.status,
            partial_reasons=parsed.partial_reasons,
            enrollment_identifiers=parsed.enrollment_identifiers,
            errors=parsed.errors,
            redacted_fields=set(parsed.redacted_fields),
        )

    device_info = dict(parsed.device_information)
    mismatch = _detect_platform_mismatch(
        model_candidates=(
            device_info.get("ModelName"),
            device_info.get("Model"),
            device_info.get("ProductName"),
        )
    )
    if mismatch is not None:
        return _build_record(
            scope,
            payload,
            status=STATUS_MALFORMED,
            partial_reasons=(mismatch,),
            enrollment_identifiers=parsed.enrollment_identifiers,
        )

    reasons = list(parsed.partial_reasons)
    redacted = set(parsed.redacted_fields)
    shared_ipad_rejected = False
    if (
        scope.enrollment_mode == ipados_policy.BYOD_USER_ENROLLMENT
        and "IsMultiUser" in device_info
    ):
        if device_info.get("IsMultiUser") is True:
            reasons.append(REASON_SHARED_IPAD_REQUIRES_SUPERVISED)
            shared_ipad_rejected = True
        del device_info["IsMultiUser"]
        redacted.add("IsMultiUser")

    profile_eval: Mapping[str, Any] | None = None
    permitted: Mapping[str, Any] = {}
    if scope.surface == "DeviceInformation":
        profile_eval = evaluate_capability_profile(
            device_info.get("ModelName"),
            device_info.get("OSVersion"),
            scope.evaluated_at or scope.queried_at,
            profile=profile,
        )
        if profile_eval["is_stale"]:
            reasons.append(REASON_STALE_PROFILE)
        if not profile_eval["model_matched"]:
            reasons.append(REASON_UNKNOWN_MODEL)
        permitted = _derive_permitted_traits(
            scope=scope,
            device_info=device_info,
            profile_eval=profile_eval,
            shared_ipad_rejected=shared_ipad_rejected,
        )

    if scope.surface == "InstalledApplicationList":
        app_scope = (
            "mdm_byod_managed_only"
            if scope.enrollment_mode == ipados_policy.BYOD_USER_ENROLLMENT
            else "mdm_supervised_full"
        )
        apps_complete = (
            parsed.status == STATUS_COMPLETE
            and scope.enrollment_mode == ipados_policy.SUPERVISED
            and scope.pagination is None
        )
        installed_apps: tuple[Mapping[str, Any], ...] | None = parsed.installed_applications
    else:
        app_scope = "none"
        apps_complete = False
        installed_apps = ()

    final_status = STATUS_PARTIAL if reasons else parsed.status
    return _build_record(
        scope,
        payload,
        status=final_status,
        partial_reasons=tuple(reasons),
        capability_profile=profile_eval,
        permitted_traits=permitted,
        device_information=device_info,
        installed_applications=installed_apps,
        security_info=parsed.security_info,
        enrollment_identifiers=parsed.enrollment_identifiers,
        errors=parsed.errors,
        redacted_fields=redacted,
        app_enumeration_scope=app_scope,
        installed_applications_complete=apps_complete,
    )


def catalog_projection(record: IpadosInventoryRecord) -> dict[str, Any]:
    """Return only catalog-safe iPadOS product identity, never unit identifiers or guessed revisions."""
    if not isinstance(record, IpadosInventoryRecord):
        raise IpadosContractError("record must be an IpadosInventoryRecord")
    if record.status in {STATUS_DENIED, STATUS_DEFERRED, STATUS_UNSUPPORTED, STATUS_MALFORMED}:
        return {
            "hardware_catalog": {},
            "software_catalog": {"os_family": ipados_policy.OS_FAMILY_IPADOS, "operating_system": {}, "applications": []},
            "catalog_id": None,
            "match_confidence": None,
        }

    hardware: dict[str, Any] = {}
    if record.device_information:
        hardware = {
            "manufacturer": "Apple",
            "os_family": ipados_policy.OS_FAMILY_IPADOS,
            "device_class": ipados_policy.DEVICE_CLASS_IPAD,
            "hardware_revision": "unknown",
        }
        for key in ("ModelName", "Model", "ModelNumber", "ProductName", "IsAppleSilicon"):
            if key in record.device_information:
                hardware[key] = record.device_information[key]
    elif record.app_scoped_traits:
        hardware = {
            "manufacturer": "Apple",
            "os_family": ipados_policy.OS_FAMILY_IPADOS,
            "device_class": ipados_policy.DEVICE_CLASS_IPAD,
            "hardware_revision": "unknown",
        }
        for key in ("model", "localizedModel", "userInterfaceIdiom", "modelIdentifier"):
            if key in record.app_scoped_traits:
                hardware[key] = record.app_scoped_traits[key]

    operating_system: dict[str, Any] = {}
    for key in ("OSVersion", "BuildVersion"):
        if key in record.device_information:
            operating_system[key] = record.device_information[key]
    if not operating_system and "systemVersion" in record.app_scoped_traits:
        operating_system["OSVersion"] = record.app_scoped_traits["systemVersion"]

    applications = [
        {
            key: app[key]
            for key in ("Identifier", "Name", "Version", "ShortVersion", "Source")
            if key in app
        }
        for app in (record.installed_applications or ())
    ]
    projection = {
        "hardware_catalog": hardware,
        "software_catalog": {
            "os_family": ipados_policy.OS_FAMILY_IPADOS,
            "operating_system": operating_system,
            "applications": applications,
        },
        "catalog_id": None,
        "match_confidence": None,
    }
    for path in _user_data_paths(
        {
            "hardware_catalog": hardware,
            "software_catalog": projection["software_catalog"],
        }
    ):
        raise IpadosContractError(f"catalog projection would carry user_data field {path!r}")
    return projection


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic Apple iPadOS fixture."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise IpadosContractError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IpadosContractError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate synthetic marker, pinned metadata, scope rules, and required categories."""
    if not isinstance(document, Mapping):
        raise IpadosContractError("fixture must be an object")
    keys = set(document)
    if keys - FIXTURE_FIELDS:
        raise IpadosContractError(f"unknown fixture fields: {sorted(keys - FIXTURE_FIELDS)}")
    if FIXTURE_FIELDS - keys:
        raise IpadosContractError(f"missing fixture fields: {sorted(FIXTURE_FIELDS - keys)}")
    if document["synthetic"] is not True:
        raise IpadosContractError("fixture must be labeled synthetic")
    if document["contract"] != "uad.e11.apple.ipados":
        raise IpadosContractError("fixture contract must be 'uad.e11.apple.ipados'")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise IpadosContractError("description must be a non-empty string")

    meta = document["apple_ipados"]
    if not isinstance(meta, Mapping) or set(meta) != META_FIELDS:
        raise IpadosContractError(f"apple_ipados must have exactly {sorted(META_FIELDS)}")
    if meta["documentation_read_at"] != ipados_policy.DOCUMENTATION_READ_AT:
        raise IpadosContractError("apple_ipados.documentation_read_at does not match the pin")
    if meta["platform_matrix_status"] != ipados_policy.PLATFORM_MATRIX_STATUS:
        raise IpadosContractError("apple_ipados.platform_matrix_status does not match the policy")
    if meta["profile_id"] != ipados_policy.PINNED_CAPABILITY_PROFILE["profile_id"]:
        raise IpadosContractError("apple_ipados.profile_id does not match the pin")
    if meta["profile_version"] != ipados_policy.PINNED_CAPABILITY_PROFILE["profile_version"]:
        raise IpadosContractError("apple_ipados.profile_version does not match the pin")
    if meta["pinned_at"] != ipados_policy.PINNED_CAPABILITY_PROFILE["pinned_at"]:
        raise IpadosContractError("apple_ipados.pinned_at does not match the pin")

    base = document["base_scope"]
    scope_fields = {
        "tenant_id",
        "device_id",
        "os_family",
        "enrollment_mode",
        "queried_at",
        "evaluated_at",
        "managed_apps_only",
        "pagination",
    }
    if not isinstance(base, Mapping) or set(base) != scope_fields:
        raise IpadosContractError(f"base_scope must have exactly {sorted(scope_fields)}")

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise IpadosContractError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for index, case in enumerate(cases):
        where = f"cases[{index}]"
        if not isinstance(case, Mapping):
            raise IpadosContractError(f"{where} must be an object")
        ckeys = set(case)
        if CASE_FIELDS - ckeys:
            raise IpadosContractError(f"{where} missing fields: {sorted(CASE_FIELDS - ckeys)}")
        if ckeys - CASE_FIELDS - CASE_OPTIONAL_FIELDS:
            raise IpadosContractError(
                f"{where} has unknown fields: {sorted(ckeys - CASE_FIELDS - CASE_OPTIONAL_FIELDS)}"
            )
        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
            raise IpadosContractError(f"{where}.id must be kebab-case")
        if cid in seen_ids:
            raise IpadosContractError(f"{where}.id is duplicated")
        seen_ids.add(cid)
        if not isinstance(case["surface"], str) or not case["surface"]:
            raise IpadosContractError(f"{where}.surface must be a non-empty string")
        if not isinstance(case["scope"], Mapping):
            raise IpadosContractError(f"{where}.scope must be an object")
        if case["scope"].keys() - scope_fields:
            raise IpadosContractError(f"{where}.scope has unknown fields")
        expected = case["expected"]
        if not isinstance(expected, Mapping) or set(expected) != EXPECTED_FIELDS:
            raise IpadosContractError(
                f"{where}.expected must have exactly {sorted(EXPECTED_FIELDS)}"
            )
        if expected["status"] not in STATUSES:
            raise IpadosContractError(f"{where}.expected.status is unknown")
        case_tags = case["tags"]
        if (
            not isinstance(case_tags, list)
            or not case_tags
            or not all(isinstance(t, str) and t in ALLOWED_TAGS for t in case_tags)
        ):
            raise IpadosContractError(f"{where}.tags are invalid")
        seen_tags.update(case_tags)

    if REQUIRED_FIXTURE_CATEGORIES - seen_tags:
        raise IpadosContractError(
            f"missing required replay categories: {sorted(REQUIRED_FIXTURE_CATEGORIES - seen_tags)}"
        )
    return dict(document)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the iPadOS replay cases as Markdown."""
    lines = [
        "| case | surface | enrollment | profile | status |",
        "|---|---|---|---|---|",
    ]
    base = fixture["base_scope"]
    for case in fixture["cases"]:
        enrollment = case["scope"].get("enrollment_mode", base["enrollment_mode"])
        expected = case["expected"]
        lines.append(
            f"| `{case['id']}` | {case['surface']} | {enrollment} | "
            f"{expected['capability_profile_status']} | {expected['status']} |"
        )
    return "\n".join(lines)
