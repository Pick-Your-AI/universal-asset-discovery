"""Permission-aware Android current-profile PackageManager and Build adapter.

Implements UAD-E11-WP01-T01 (#734) and the contract at
``docs/architecture/contracts/e11-01-android-collector.md``:
  - Collects current-profile software observations (``PackageManager``) and
    hardware/OS build observations (``Build`` / ``Build.VERSION``) via an
    offline, permission-aware adapter backed by
    ``collectors/android/platform/capability_registry.py``.
  - Emits a canonical ``schemas/observations/v1.json`` envelope carrying
    provenance (``raw_sha256``, ``normalized_sha256``, ``lineage``,
    ``device_local`` origin) and explicit per-surface and per-capability status.
  - Enforces Android 11+ (API 30+) package visibility rules, strict current-
    profile isolation, and the invariant that invisible, filtered, denied, or
    other-profile packages remain ``unknown`` and never imply uninstall.
  - Preserves PostgreSQL three-collection separation (``user_data``,
    ``hardware_catalog``, ``software_catalog``), passive-only execution
    (ADR 0002), explicit unknown/unverified fields without fabrication, and
    consent gating.

Python 3.12+ standard library only; 100% offline.
"""
from __future__ import annotations

from collections.abc import Mapping
import copy
from dataclasses import dataclass
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid


def _load_capability_registry() -> Any:
    """Load collectors/android/platform/capability_registry.py safely."""
    module_name = "uad_e11_wp01_dep_android_capability_registry"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    registry_path = (
        Path(__file__).resolve().parents[1] / "platform" / "capability_registry.py"
    )
    spec = importlib.util.spec_from_file_location(module_name, registry_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load capability registry at {registry_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


capability_registry = _load_capability_registry()

COLLECTOR_ID = "android_collector"
COLLECTOR_VERSION = "android-collector-1.0.0"
SCHEMA_VERSION = "1.0.0"
CAPABILITY_REGISTRY_VERSION = "android-15-api-35-v1"
PINNED_PLATFORM = dict(capability_registry.PINNED_PLATFORM)

DEFAULT_SOURCE_ID = str(
    uuid.uuid5(uuid.NAMESPACE_URL, "https://uad.example.invalid/sources/android-collector")
)
OBSERVATION_UUID_NAMESPACE = uuid.UUID("a11d0001-0000-4000-8000-000000000734")

SUPPORTED_ENROLLMENTS = frozenset(
    {"none", "work_profile", "profile_owner", "device_owner"}
)
SUPPORTED_PROFILE_KINDS = frozenset({"personal", "work"})
SURFACE_STATES = frozenset({"available", "denied", "api_unavailable"})
CONSENT_STATES = frozenset({"allowed", "denied", "revoked", "missing"})

USER_DATA_ONLY_KEYS = frozenset(
    set(capability_registry.USER_DATA_ONLY_CAPABILITIES)
    | {"device_id", "tenant_id", "profile_id", "profile_kind", "enrollment_uuid"}
)
FORBIDDEN_ACTIONS = frozenset(
    set(capability_registry.CONTROL_CAPABILITIES)
    | {
        "compute_execute",
        "workload_execute",
        "uninstall_package",
        "force_package_query",
        "adb_root_shell",
    }
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class AndroidCollectorError(ValueError):
    """Typed failure raised when inputs violate the Android collector contract."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class PassiveOnlyViolationError(AndroidCollectorError):
    """Raised when a passive-only / compute-opt-in boundary is violated."""


def canonical_json(value: Any) -> bytes:
    """Serialize JSON canonically for deterministic SHA-256 lineage."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_digest(data: bytes) -> str:
    """Return prefixed SHA-256 digest matching uad_provenance conventions."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def parse_utc_timestamp(value: Any, field_name: str = "observed_at") -> datetime:
    """Validate an ISO-8601 UTC timestamp ending in Z; never rewrites input."""
    if not isinstance(value, str) or not value.strip() or not value.endswith("Z"):
        raise AndroidCollectorError(
            "invalid_timestamp",
            f"{field_name} must be an ISO-8601 UTC timestamp ending in 'Z', got {value!r}",
        )
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AndroidCollectorError(
            "invalid_timestamp", f"{field_name} is not a valid timestamp: {value!r}"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AndroidCollectorError(
            "invalid_timestamp", f"{field_name} lacks UTC offset: {value!r}"
        )
    if parsed.utcoffset().total_seconds() != 0:
        raise AndroidCollectorError(
            "invalid_timestamp", f"{field_name} must be UTC: {value!r}"
        )
    return parsed


def validate_uuid(value: Any, field_name: str) -> str:
    """Require a lowercase canonical UUID string."""
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise AndroidCollectorError(
            "invalid_uuid", f"{field_name} must be a lowercase UUID, got {value!r}"
        )
    return value


def catalog_projection_leaks(projection: Mapping[str, Any]) -> list[str]:
    """Return any user_data-only keys present anywhere in a catalog projection."""
    leaks: list[str] = []

    def _walk(node: Any, prefix: str) -> None:
        if isinstance(node, Mapping):
            for key, val in node.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                if str(key) in USER_DATA_ONLY_KEYS:
                    leaks.append(path)
                _walk(val, path)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{prefix}[{idx}]")

    _walk(projection, "")
    return sorted(set(leaks))


@dataclass(frozen=True)
class PackageSnapshot:
    """One synthetic PackageManager PackageInfo snapshot entry."""

    package_name: str
    profile_id: int
    version_code: int
    version_name: str | None = None
    installer_package: str | None = None
    matches_intents: tuple[str, ...] = ()
    visibility_exempt: bool = False
    raw_payload: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.package_name, str) or not self.package_name.strip():
            raise AndroidCollectorError(
                "invalid_package_name", "package_name must be a non-empty string"
            )
        if (
            isinstance(self.profile_id, bool)
            or not isinstance(self.profile_id, int)
            or self.profile_id < 0
        ):
            raise AndroidCollectorError(
                "invalid_profile_id",
                f"profile_id must be an integer >= 0, got {self.profile_id!r}",
            )
        if (
            isinstance(self.version_code, bool)
            or not isinstance(self.version_code, int)
            or self.version_code < 1
        ):
            raise AndroidCollectorError(
                "invalid_version_code",
                f"version_code must be a positive integer, got {self.version_code!r}",
            )
        if self.version_name is not None:
            if not isinstance(self.version_name, str) or not self.version_name.strip():
                raise AndroidCollectorError(
                    "invalid_version_name",
                    f"version_name must be null or a non-empty string, got {self.version_name!r}",
                )
        if self.installer_package is not None and (
            not isinstance(self.installer_package, str)
            or not self.installer_package.strip()
        ):
            raise AndroidCollectorError(
                "invalid_installer_package",
                "installer_package must be null or a non-empty string",
            )

    @property
    def version_name_state(self) -> str:
        return "observed" if self.version_name is not None else "unknown"

    def raw_lineage_payload(self) -> dict[str, Any]:
        if self.raw_payload is not None:
            return dict(self.raw_payload)
        return {
            "package_name": self.package_name,
            "profile_id": self.profile_id,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "installer_package": self.installer_package,
        }

    def raw_sha256(self) -> str:
        return sha256_digest(canonical_json(self.raw_lineage_payload()))

    def to_observed_dict(self) -> dict[str, Any]:
        return {
            "package_name": self.package_name,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "version_name_state": self.version_name_state,
            "installer_package": self.installer_package,
            "raw_sha256": self.raw_sha256(),
        }

    @classmethod
    def from_mapping(cls, raw: Any) -> PackageSnapshot:
        if not isinstance(raw, Mapping):
            raise AndroidCollectorError(
                "invalid_package_entry", "installed package entry must be an object"
            )
        matches = raw.get("matches_intents", ())
        if not isinstance(matches, (list, tuple)) or not all(
            isinstance(item, str) for item in matches
        ):
            raise AndroidCollectorError(
                "invalid_matches_intents", "matches_intents must be a list of strings"
            )
        raw_payload = raw.get("raw_payload")
        if raw_payload is not None and not isinstance(raw_payload, Mapping):
            raise AndroidCollectorError(
                "invalid_raw_payload", "raw_payload must be null or an object"
            )
        return cls(
            package_name=raw.get("package_name"),  # type: ignore[arg-type]
            profile_id=raw.get("profile_id"),  # type: ignore[arg-type]
            version_code=raw.get("version_code"),  # type: ignore[arg-type]
            version_name=raw.get("version_name"),
            installer_package=raw.get("installer_package"),
            matches_intents=tuple(matches),
            visibility_exempt=bool(raw.get("visibility_exempt", False)),
            raw_payload=raw_payload,
        )


@dataclass(frozen=True)
class CollectorContext:
    """Caller context for one current-profile Android collection run."""

    tenant_id: str
    device_id: str
    enrollment_uuid: str
    profile_id: int
    profile_kind: str
    enrollment: str
    api_level: int
    target_sdk: int
    observed_at: str
    ingested_at: str | None = None
    source_id: str = DEFAULT_SOURCE_ID
    observation_id: str | None = None
    consent_status: str = "allowed"
    granted_permissions: tuple[str, ...] = ()
    declared_queries_packages: tuple[str, ...] = ()
    declared_queries_intents: tuple[str, ...] = ()
    explicit_queries: tuple[str, ...] = ()
    package_manager_state: str = "available"
    build_state: str = "available"
    requested_actions: tuple[str, ...] = ()
    compute_opt_in_granted: bool = False

    def __post_init__(self) -> None:
        validate_uuid(self.tenant_id, "tenant_id")
        validate_uuid(self.device_id, "device_id")
        validate_uuid(self.enrollment_uuid, "enrollment_uuid")
        validate_uuid(self.source_id, "source_id")
        if self.observation_id is not None:
            validate_uuid(self.observation_id, "observation_id")

        if (
            isinstance(self.profile_id, bool)
            or not isinstance(self.profile_id, int)
            or self.profile_id < 0
        ):
            raise AndroidCollectorError(
                "invalid_profile_id",
                f"profile_id must be integer >= 0, got {self.profile_id!r}",
            )
        if self.profile_kind not in SUPPORTED_PROFILE_KINDS:
            raise AndroidCollectorError(
                "unsupported_profile_kind",
                f"profile_kind {self.profile_kind!r} is unsupported",
            )
        if self.enrollment not in SUPPORTED_ENROLLMENTS:
            raise AndroidCollectorError(
                "unsupported_enrollment",
                f"enrollment {self.enrollment!r} is unsupported",
            )
        if (
            isinstance(self.api_level, bool)
            or not isinstance(self.api_level, int)
            or self.api_level < 1
        ):
            raise AndroidCollectorError(
                "invalid_platform_input", f"invalid api_level: {self.api_level!r}"
            )
        if (
            isinstance(self.target_sdk, bool)
            or not isinstance(self.target_sdk, int)
            or self.target_sdk < 1
        ):
            raise AndroidCollectorError(
                "invalid_platform_input", f"invalid target_sdk: {self.target_sdk!r}"
            )

        observed_dt = parse_utc_timestamp(self.observed_at, "observed_at")
        ingested_str = self.ingested_at if self.ingested_at is not None else self.observed_at
        ingested_dt = parse_utc_timestamp(ingested_str, "ingested_at")
        if ingested_dt < observed_dt:
            raise AndroidCollectorError(
                "timestamp_skew", "ingested_at cannot be earlier than observed_at"
            )

        if self.consent_status not in CONSENT_STATES:
            raise AndroidCollectorError(
                "invalid_consent_status",
                f"consent_status {self.consent_status!r} must be one of {sorted(CONSENT_STATES)}",
            )
        if self.package_manager_state not in SURFACE_STATES:
            raise AndroidCollectorError(
                "invalid_surface_state",
                f"package_manager_state {self.package_manager_state!r} is invalid",
            )
        if self.build_state not in SURFACE_STATES:
            raise AndroidCollectorError(
                "invalid_surface_state",
                f"build_state {self.build_state!r} is invalid",
            )

        if self.compute_opt_in_granted:
            raise PassiveOnlyViolationError(
                "passive_phase1_violation",
                "passive Android discovery forbids active compute participation without separate opt-in",
            )
        for action in self.requested_actions:
            if action in FORBIDDEN_ACTIONS or capability_registry.is_passive_control(action):
                raise PassiveOnlyViolationError(
                    "passive_phase1_violation",
                    f"requested action {action!r} is forbidden in passive Phase 1",
                )

    @property
    def effective_ingested_at(self) -> str:
        return self.ingested_at if self.ingested_at is not None else self.observed_at


def _build_device_local_origin(context: CollectorContext) -> dict[str, str]:
    return {
        "kind": "device_local",
        "tenant_id": context.tenant_id,
        "device_id": context.device_id,
        "collector": COLLECTOR_ID,
        "locator": f"android/profile-{context.profile_id}/package-manager-build",
    }


def _resolve_build_surface(
    context: CollectorContext,
    raw_build: Mapping[str, Any],
    resolutions: Mapping[str, Any],
) -> tuple[
    dict[str, Any],
    dict[str, Any],
    dict[str, str],
    list[str],
    list[str],
    dict[str, Any],
    list[str],
]:
    """Resolve Build / Build.VERSION fields and restricted identifiers."""
    redacted_fields: set[str] = set()
    observed_build: dict[str, Any] = {}
    unavailable_fields: dict[str, str] = {}
    unknown_fields: list[str] = []
    omitted_restricted: set[str] = set()
    user_data_identifiers: dict[str, Any] = {"enrollment_uuid": context.enrollment_uuid}

    if context.build_state == "api_unavailable":
        surface_status = {
            "status": "unsupported",
            "inferred": False,
            "reason_code": "api_not_available",
            "api_level": context.api_level,
            "detail": "Build API unavailable in current execution environment",
        }
        unavailable_fields = {
            field: "api_not_available" for field in sorted(capability_registry.BUILD_FIELDS)
        }
        return (
            surface_status,
            observed_build,
            unavailable_fields,
            unknown_fields,
            sorted(omitted_restricted),
            user_data_identifiers,
            sorted(redacted_fields),
        )

    if context.build_state == "denied":
        surface_status = {
            "status": "restricted",
            "inferred": False,
            "reason_code": "permission_denied",
            "api_level": context.api_level,
            "detail": "Build surface query denied",
        }
        return (
            surface_status,
            observed_build,
            unavailable_fields,
            unknown_fields,
            sorted(omitted_restricted),
            user_data_identifiers,
            sorted(redacted_fields),
        )

    surface_status = {
        "status": "available",
        "inferred": False,
        "reason_code": "build_field_public",
        "api_level": context.api_level,
        "detail": "Build fields resolved against API-level capability registry",
    }

    for key in sorted(raw_build):
        value = raw_build[key]
        if key in capability_registry.BUILD_FIELDS:
            res = resolutions[key]
            if res["status"] == "available":
                if value is not None:
                    observed_build[key] = copy.deepcopy(value)
            else:
                unavailable_fields[key] = res["evidence"]["reason_code"]
                redacted_fields.add(key)
        elif key in capability_registry.USER_DATA_ONLY_CAPABILITIES:
            res = resolutions[key]
            if res["status"] == "available":
                if value is not None:
                    user_data_identifiers[key] = value
            else:
                omitted_restricted.add(key)
                redacted_fields.add(key)
        else:
            unknown_fields.append(key)
            redacted_fields.add(key)

    for cap in capability_registry.RESTRICTED_IDENTIFIER_CAPABILITIES:
        if resolutions[cap]["status"] == "restricted":
            omitted_restricted.add(cap)

    return (
        surface_status,
        observed_build,
        unavailable_fields,
        unknown_fields,
        sorted(omitted_restricted),
        user_data_identifiers,
        sorted(redacted_fields),
    )


def _resolve_package_manager_surface(
    context: CollectorContext,
    packages: list[PackageSnapshot],
    resolutions: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Evaluate PackageManager visibility & current-profile package inventory."""
    queries_res = resolutions["package_visibility_queries"]
    query_all_res = resolutions["package_visibility_query_all"]

    if context.package_manager_state == "api_unavailable":
        pm_surface = {
            "status": "unsupported",
            "inferred": False,
            "reason_code": "api_not_available",
            "api_level": context.api_level,
            "detail": "PackageManager API unavailable",
        }
        visibility = {
            "visibility_limited": None,
            "visibility_mode": "api_unavailable",
            "visibility_reason": "api_not_available",
            "all_app_enumeration_assumed": False,
            "invisible_apps_state": "unknown",
            "absent_package_implies_uninstall": False,
            "cross_profile_visibility": "unknown",
        }
        explicit_results = {
            target: {
                "visible": False,
                "outcome": "unavailable",
                "reason": "api_not_available",
                "inferred_uninstalled": False,
            }
            for target in context.explicit_queries
        }
        return pm_surface, visibility, [], explicit_results, []

    if context.package_manager_state == "denied":
        reason_code = (
            query_all_res["evidence"]["reason_code"]
            if query_all_res["status"] == "restricted"
            else "permission_denied"
        )
        pm_surface = {
            "status": "restricted",
            "inferred": False,
            "reason_code": reason_code,
            "api_level": context.api_level,
            "detail": "PackageManager query denied; invisible packages remain unknown",
        }
        visibility = {
            "visibility_limited": True,
            "visibility_mode": "denied",
            "visibility_reason": reason_code,
            "all_app_enumeration_assumed": False,
            "invisible_apps_state": "unknown",
            "absent_package_implies_uninstall": False,
            "cross_profile_visibility": "unknown",
        }
        explicit_results = {
            target: {
                "visible": False,
                "outcome": "denied",
                "reason": reason_code,
                "inferred_uninstalled": False,
            }
            for target in context.explicit_queries
        }
        return pm_surface, visibility, [], explicit_results, []

    # PackageManager API is available; determine visibility scope via capability_registry.
    if context.api_level < capability_registry.VISIBILITY_FILTER_API:
        visibility_limited = False
        visibility_mode = "legacy-full"
        visibility_reason = queries_res["evidence"]["reason_code"]
    elif query_all_res["status"] == "available":
        visibility_limited = False
        visibility_mode = "enterprise-full"
        visibility_reason = query_all_res["evidence"]["reason_code"]
    else:
        visibility_limited = True
        visibility_mode = "visibility-limited"
        visibility_reason = query_all_res["evidence"]["reason_code"]

    pm_surface = {
        "status": "available",
        "inferred": False,
        "reason_code": visibility_reason,
        "api_level": context.api_level,
        "detail": "PackageManager scoped strictly to current profile",
    }
    visibility = {
        "visibility_limited": visibility_limited,
        "visibility_mode": visibility_mode,
        "visibility_reason": visibility_reason,
        "all_app_enumeration_assumed": False,
        "invisible_apps_state": "unknown",
        "absent_package_implies_uninstall": False,
        "cross_profile_visibility": "unknown",
    }

    # Strictly isolate to context.profile_id: packages in other profiles are never
    # visible, never included in raw_value, and never disclosed by explicit queries.
    current_profile_packages = sorted(
        (pkg for pkg in packages if pkg.profile_id == context.profile_id),
        key=lambda pkg: pkg.package_name,
    )
    declared_pkg_set = set(context.declared_queries_packages)
    declared_intent_set = set(context.declared_queries_intents)

    visible_snapshots: list[PackageSnapshot] = []
    for pkg in current_profile_packages:
        if not visibility_limited:
            visible_snapshots.append(pkg)
            continue
        is_declared = pkg.package_name in declared_pkg_set
        matches_intent = bool(declared_intent_set.intersection(pkg.matches_intents))
        if is_declared or matches_intent or pkg.visibility_exempt:
            visible_snapshots.append(pkg)

    visible_by_name = {pkg.package_name: pkg for pkg in visible_snapshots}
    current_profile_names = {pkg.package_name for pkg in current_profile_packages}

    explicit_results: dict[str, dict[str, Any]] = {}
    for target in context.explicit_queries:
        if target in visible_by_name:
            pkg = visible_by_name[target]
            explicit_results[target] = {
                "visible": True,
                "outcome": "allowed",
                "reason": "declared_queries_match" if visibility_limited else visibility_reason,
                "package_name": pkg.package_name,
                "version_code": pkg.version_code,
                "version_name": pkg.version_name,
                "version_name_state": pkg.version_name_state,
                "inferred_uninstalled": False,
            }
        elif target in current_profile_names:
            explicit_results[target] = {
                "visible": False,
                "outcome": "denied",
                "reason": "package_visibility_filtered",
                "inferred_uninstalled": False,
            }
        else:
            # Includes packages installed only in another profile OR absent packages:
            # current-profile PackageManager cannot distinguish them, keeps
            # cross_profile_visibility == "unknown", and never implies uninstall.
            explicit_results[target] = {
                "visible": False,
                "outcome": "unknown",
                "reason": (
                    "not_visible_in_current_profile"
                    if visibility_limited
                    else "not_observed_in_current_profile"
                ),
                "cross_profile_visibility": "unknown",
                "inferred_uninstalled": False,
            }

    visible_dicts = [pkg.to_observed_dict() for pkg in visible_snapshots]
    raw_visible_entries = [pkg.raw_lineage_payload() for pkg in visible_snapshots]
    return pm_surface, visibility, visible_dicts, explicit_results, raw_visible_entries


def _compute_quality(
    context: CollectorContext,
    pm_surface: Mapping[str, Any],
    build_surface: Mapping[str, Any],
    visibility: Mapping[str, Any],
    visible_packages: list[dict[str, Any]],
    unavailable_build_fields: Mapping[str, str],
    explicit_query_results: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    reasons: list[str] = []
    if context.consent_status != "allowed":
        return {
            "state": "unknown",
            "reasons": [f"consent_{context.consent_status}", "invisible_apps_unknown"],
        }

    pm_status = pm_surface["status"]
    build_status = build_surface["status"]

    if pm_status == "unsupported":
        reasons.append("package_manager_api_unavailable")
    elif pm_status == "restricted":
        reasons.append("package_manager_denied")

    if build_status == "unsupported":
        reasons.append("build_api_unavailable")
    elif build_status == "restricted":
        reasons.append("build_denied")

    if visibility.get("visibility_limited"):
        reasons.append("visibility_limited")
    if pm_status == "available" and not visible_packages:
        reasons.append("empty_visible_package_list")
    if unavailable_build_fields:
        reasons.append("partial_build_fields_unavailable")
    if any(not res.get("visible", False) for res in explicit_query_results.values()):
        reasons.append("explicit_query_not_visible")
    reasons.append("invisible_apps_unknown")

    if pm_status != "available" and build_status != "available":
        state = "unknown"
    elif (
        pm_status != "available"
        or build_status != "available"
        or visibility.get("visibility_limited")
        or bool(unavailable_build_fields)
        or not visible_packages
        or any(not res.get("visible", False) for res in explicit_query_results.values())
    ):
        state = "partial"
    else:
        state = "observed"

    dedup_reasons = list(dict.fromkeys(reasons))
    return {"state": state, "reasons": dedup_reasons}


def collect_current_profile_observation(
    context: CollectorContext,
    snapshot: Mapping[str, Any],
) -> dict[str, Any]:
    """Collect a current-profile PackageManager + Build observation envelope.

    Args:
        context: Validated caller, profile, permission, and consent context.
        snapshot: Mapping containing ``installed_packages`` (list of package
            mappings or ``PackageSnapshot`` instances) and ``build`` (mapping of
            ``Build`` / ``Build.VERSION`` fields).

    Returns:
        Dictionary with ``collection_performed``, ``status``, ``envelope``
        (strict ``schemas/observations/v1.json`` object), ``provenance``,
        ``capability_status``, ``user_data_record``,
        ``hardware_catalog_projection``, and ``software_catalog_projection``.
    """
    if not isinstance(context, CollectorContext):
        raise AndroidCollectorError("invalid_context", "context must be CollectorContext")
    if not isinstance(snapshot, Mapping):
        raise AndroidCollectorError("invalid_snapshot", "snapshot must be an object")

    raw_packages = snapshot.get("installed_packages", ())
    if not isinstance(raw_packages, (list, tuple)):
        raise AndroidCollectorError(
            "invalid_installed_packages", "installed_packages must be a list"
        )
    packages = [
        pkg if isinstance(pkg, PackageSnapshot) else PackageSnapshot.from_mapping(pkg)
        for pkg in raw_packages
    ]

    raw_build = snapshot.get("build", {})
    if not isinstance(raw_build, Mapping):
        raise AndroidCollectorError("invalid_build_snapshot", "build must be an object")

    resolutions = capability_registry.resolve_all(
        api_level=context.api_level,
        target_sdk=context.target_sdk,
        permissions=context.granted_permissions,
        enrollment=context.enrollment,
    )

    origin = _build_device_local_origin(context)

    if context.consent_status != "allowed":
        consent_reason = f"consent_{context.consent_status}"
        pm_surface = {
            "status": "restricted",
            "inferred": False,
            "reason_code": consent_reason,
            "api_level": context.api_level,
            "detail": "Passive collection blocked because consent is not allowed",
        }
        build_surface = {
            "status": "restricted",
            "inferred": False,
            "reason_code": consent_reason,
            "api_level": context.api_level,
            "detail": "Build collection blocked because consent is not allowed",
        }
        visibility = {
            "visibility_limited": None,
            "visibility_mode": "consent_blocked",
            "visibility_reason": consent_reason,
            "all_app_enumeration_assumed": False,
            "invisible_apps_state": "unknown",
            "absent_package_implies_uninstall": False,
            "cross_profile_visibility": "unknown",
        }
        explicit_results = {
            target: {
                "visible": False,
                "outcome": "denied_no_consent",
                "reason": consent_reason,
                "inferred_uninstalled": False,
            }
            for target in context.explicit_queries
        }
        raw_value: dict[str, Any] = {
            "collector": COLLECTOR_ID,
            "collection_performed": False,
            "consent_status": context.consent_status,
            "profile_id": context.profile_id,
            "profile_kind": context.profile_kind,
            "enrollment": context.enrollment,
            "api_level": context.api_level,
            "target_sdk": context.target_sdk,
            "build": {},
            "visible_packages": [],
        }
        observed_build: dict[str, Any] = {}
        unavailable_build_fields: dict[str, str] = {}
        unknown_build_fields: list[str] = []
        omitted_restricted = sorted(capability_registry.RESTRICTED_IDENTIFIER_CAPABILITIES)
        user_data_identifiers = {"enrollment_uuid": context.enrollment_uuid}
        redacted_fields: list[str] = []
        visible_packages: list[dict[str, Any]] = []
        collection_performed = False
        result_status = "denied"
    else:
        (
            build_surface,
            observed_build,
            unavailable_build_fields,
            unknown_build_fields,
            omitted_restricted,
            user_data_identifiers,
            redacted_fields,
        ) = _resolve_build_surface(context, raw_build, resolutions)
        (
            pm_surface,
            visibility,
            visible_packages,
            explicit_results,
            raw_visible_entries,
        ) = _resolve_package_manager_surface(context, packages, resolutions)

        # Raw value records only what the current-profile adapter legitimately
        # observed (never restricted serials/IMEIs/MACs when denied, and never
        # packages from other Android profiles).
        raw_value = {
            "collector": COLLECTOR_ID,
            "collection_performed": True,
            "profile_id": context.profile_id,
            "profile_kind": context.profile_kind,
            "enrollment": context.enrollment,
            "api_level": context.api_level,
            "target_sdk": context.target_sdk,
            "package_manager_state": context.package_manager_state,
            "build_state": context.build_state,
            "build": copy.deepcopy(observed_build),
            "visible_packages": raw_visible_entries,
            "explicit_queries": list(context.explicit_queries),
            "redacted_field_names": list(redacted_fields),
        }
        collection_performed = True
        if pm_surface["status"] == "available" and build_surface["status"] == "available":
            result_status = "collected"
        elif pm_surface["status"] == "unsupported" and build_surface["status"] == "unsupported":
            result_status = "unavailable"
        elif pm_surface["status"] == "restricted" and build_surface["status"] == "restricted":
            result_status = "denied"
        else:
            result_status = "partial"

    raw_sha256 = sha256_digest(canonical_json(raw_value))
    source_record_id = (
        f"android-collector:profile-{context.profile_id}:{raw_sha256.removeprefix('sha256:')[:16]}"
    )
    observation_id = context.observation_id or str(
        uuid.uuid5(
            OBSERVATION_UUID_NAMESPACE,
            f"{context.source_id}|{source_record_id}|{context.device_id}|{context.observed_at}",
        )
    )

    capability_status = {
        "pinned_platform": dict(PINNED_PLATFORM),
        "registry_version": CAPABILITY_REGISTRY_VERSION,
        "surfaces": {
            "package_manager": pm_surface,
            "build": build_surface,
        },
        "capabilities": {
            cap_id: {
                "status": res["status"],
                "inferred": res["inferred"],
                "reason_code": res["evidence"]["reason_code"],
                "api_level": res["evidence"]["api_level"],
            }
            for cap_id, res in sorted(resolutions.items())
        },
    }

    normalized_core: dict[str, Any] = {
        "collection": "user_data",
        "collection_performed": collection_performed,
        "tenant_id": context.tenant_id,
        "device_id": context.device_id,
        "enrollment_uuid": context.enrollment_uuid,
        "profile_id": context.profile_id,
        "profile_kind": context.profile_kind,
        "enrollment": context.enrollment,
        "consent_status": context.consent_status,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "zero_device_control_commands": True,
        "capability_status": capability_status,
        "visibility": visibility,
        "build": observed_build,
        "unavailable_build_fields": unavailable_build_fields,
        "unknown_build_fields": unknown_build_fields,
        "omitted_restricted_fields": omitted_restricted,
        "user_data_identifiers": user_data_identifiers,
        "visible_packages": visible_packages,
        "visible_package_count": len(visible_packages),
        "explicit_query_results": explicit_results,
        "redacted_fields": redacted_fields,
    }
    normalized_sha256 = sha256_digest(canonical_json(normalized_core))

    provenance = {
        "raw_sha256": raw_sha256,
        "normalized_sha256": normalized_sha256,
        "lineage": [raw_sha256, normalized_sha256],
        "origin": origin,
        "collector": COLLECTOR_ID,
        "collector_version": COLLECTOR_VERSION,
        "capability_registry_version": CAPABILITY_REGISTRY_VERSION,
    }

    normalized_value = {
        **normalized_core,
        "provenance": provenance,
    }

    quality = _compute_quality(
        context,
        pm_surface,
        build_surface,
        visibility,
        visible_packages,
        unavailable_build_fields,
        explicit_results,
    )

    envelope = {
        "source_id": context.source_id,
        "source_record_id": source_record_id,
        "device_id": context.device_id,
        "observation_id": observation_id,
        "observed_at": context.observed_at,
        "ingested_at": context.effective_ingested_at,
        "schema_version": SCHEMA_VERSION,
        "collector_version": COLLECTOR_VERSION,
        "raw_value": raw_value,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": quality,
    }

    user_data_record = {
        "collection": "user_data",
        "tenant_id": context.tenant_id,
        "device_id": context.device_id,
        "enrollment_uuid": context.enrollment_uuid,
        "profile_id": context.profile_id,
        "profile_kind": context.profile_kind,
        "enrollment": context.enrollment,
        "observed_at": context.observed_at,
        "user_data_identifiers": copy.deepcopy(user_data_identifiers),
        "omitted_restricted_fields": list(omitted_restricted),
        "cross_profile_visibility": "unknown",
        "invisible_apps_state": "unknown",
        "absent_package_implies_uninstall": False,
        "installations": copy.deepcopy(visible_packages),
    }

    hardware_catalog_projection = {
        "collection": "hardware_catalog",
        "platform": "android",
        "api_level": context.api_level,
        "build": {
            k: v
            for k, v in observed_build.items()
            if k in capability_registry.BUILD_FIELDS
        },
    }

    software_catalog_projection = {
        "collection": "software_catalog",
        "ecosystem": "android_apk",
        "packages": [
            {
                "package_name": pkg["package_name"],
                "version_code": pkg["version_code"],
                "version_name": pkg["version_name"],
                "version_name_state": pkg["version_name_state"],
                "raw_sha256": pkg["raw_sha256"],
            }
            for pkg in visible_packages
        ],
    }

    leaks = catalog_projection_leaks(hardware_catalog_projection) + catalog_projection_leaks(
        software_catalog_projection
    )
    if leaks:
        raise AndroidCollectorError(
            "catalog_boundary_leak",
            f"user_data-only field(s) leaked into catalog projection: {leaks}",
        )

    return {
        "status": result_status,
        "collection_performed": collection_performed,
        "envelope": envelope,
        "provenance": provenance,
        "capability_status": capability_status,
        "user_data_record": user_data_record,
        "hardware_catalog_projection": hardware_catalog_projection,
        "software_catalog_projection": software_catalog_projection,
    }
