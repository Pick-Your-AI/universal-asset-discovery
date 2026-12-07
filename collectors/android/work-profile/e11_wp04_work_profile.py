"""Android work-profile-scoped inventory & revocation collector (stdlib only).

Implements UAD-E11-WP04-T01 (#775):
  - Separates personal (``profile_scope="personal"``, ``profile_id=0``) and
    managed work-profile (``profile_scope="work"``, ``profile_id>=1``) package
    inventory observations inside ``user_data``.
  - Guarantees that the same ``package_name`` installed under personal and
    managed work contexts produces distinct observations with independent
    ``observation_id``, ``source_record_id``, ``scope_key``, and lineage.
  - Scopes profile-removal invalidation (e.g. ``ACTION_MANAGED_PROFILE_REMOVED``)
    strictly to the removed ``work`` profile while preserving historical
    observations and leaving ``personal`` scope active and unaffected.
  - Enforces API 30+ package visibility rules from
    ``collectors/android/platform/capability_registry.py``, three-collection
    separation (``user_data``, ``hardware_catalog``, ``software_catalog``),
    explicit ``unverified_fields``, passive-only boundaries (zero device
    control / wipe / compute actions), and fail-closed input validation.

Python 3.12+ standard library only, 100% offline.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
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

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402


def _load_module(name: str, path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"unable to load module at {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(
    "e11_wp04_work_profile_policy",
    HERE / "e11_wp04_work_profile_policy.py",
)
capability_registry = _load_module(
    "e11_wp04_dep_android_capability_registry",
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py",
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_PACKAGE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+$")
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

FIXTURE_REQUIRED_FIELDS = frozenset(
    {"contract", "work_item", "issue", "synthetic", "pinned_platform", "identities", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset({"id", "kind", "tags"})


class WorkProfileContractError(ValueError):
    """Raised when an input, scope, package, or revocation violates the contract."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class WorkProfileBoundaryError(WorkProfileContractError):
    """Raised when a three-collection, tenant, or passive-only boundary is breached."""


def parse_utc_timestamp(value: Any, *, field_name: str = "timestamp") -> datetime:
    """Strictly parse an ISO-8601 UTC timestamp ending in Z."""
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise WorkProfileContractError(
            "invalid_timestamp",
            f"{field_name} must be an ISO-8601 UTC timestamp ending in Z, got {value!r}",
        )
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise WorkProfileContractError(
            "invalid_timestamp",
            f"{field_name} is not a valid calendar timestamp: {value!r}",
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise WorkProfileContractError(
            "invalid_timestamp",
            f"{field_name} must use UTC offset Z, got {value!r}",
        )
    return parsed


def _require_uuid(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise WorkProfileContractError(
            "invalid_uuid",
            f"{field_name} must be a lowercase UUID, got {value!r}",
        )
    return value


@dataclass(frozen=True)
class InstalledPackageRecord:
    """Typed Android package entry scoped to a specific profile."""

    package_name: str
    profile_id: int
    profile_scope: str
    version_code: int
    version_name: str | None = None
    app_label: str | None = None
    installer_package: str | None = None
    matches_intents: tuple[str, ...] = ()
    visibility_exempt: bool = False
    raw_payload: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.package_name, str) or not _PACKAGE_RE.fullmatch(self.package_name):
            raise WorkProfileContractError(
                "invalid_package_name",
                f"package_name must be a valid Android applicationId, got {self.package_name!r}",
            )
        if self.profile_scope not in policy.PROFILE_SCOPES:
            raise WorkProfileContractError(
                "unsupported_profile_scope",
                f"profile_scope {self.profile_scope!r} is unsupported",
            )
        if isinstance(self.profile_id, bool) or not isinstance(self.profile_id, int) or self.profile_id < 0:
            raise WorkProfileContractError(
                "invalid_profile_id",
                f"profile_id must be integer >= 0, got {self.profile_id!r}",
            )
        if self.profile_scope == policy.PROFILE_PERSONAL and self.profile_id != 0:
            raise WorkProfileContractError(
                "invalid_personal_profile_id",
                f"personal profile requires profile_id 0, got {self.profile_id!r}",
            )
        if self.profile_scope == policy.PROFILE_WORK and self.profile_id == 0:
            raise WorkProfileContractError(
                "invalid_work_profile_id",
                f"work profile requires profile_id >= 1, got {self.profile_id!r}",
            )
        if isinstance(self.version_code, bool) or not isinstance(self.version_code, int) or self.version_code < 1:
            raise WorkProfileContractError(
                "invalid_version_code",
                f"version_code must be integer >= 1, got {self.version_code!r}",
            )
        if self.version_name is not None and (
            not isinstance(self.version_name, str) or not self.version_name.strip()
        ):
            raise WorkProfileContractError(
                "invalid_version_name",
                f"version_name must be null or a non-empty string, got {self.version_name!r}",
            )
        if self.app_label is not None and (
            not isinstance(self.app_label, str) or not self.app_label.strip()
        ):
            raise WorkProfileContractError(
                "invalid_app_label",
                f"app_label must be null or a non-empty string, got {self.app_label!r}",
            )

    @property
    def version_name_state(self) -> str:
        return "observed" if self.version_name is not None else "unknown"

    def raw_lineage_payload(self) -> dict[str, Any]:
        if self.raw_payload is not None:
            return dict(self.raw_payload)
        payload: dict[str, Any] = {
            "packageName": self.package_name,
            "profileUserId": self.profile_id,
            "profileScope": self.profile_scope,
            "longVersionCode": self.version_code,
            "versionName": self.version_name,
        }
        if self.app_label is not None:
            payload["appLabel"] = self.app_label
        if self.installer_package is not None:
            payload["installerPackageName"] = self.installer_package
        return payload

    def raw_lineage_digest(self) -> str:
        return sha256(canonical(self.raw_lineage_payload()))


@dataclass(frozen=True)
class ProfileScopeContext:
    """Execution context for one profile-scoped passive collection pass."""

    tenant_id: str
    device_id: str
    enrollment_uuid: str
    source_id: str
    profile_scope: str
    profile_id: int
    enrollment: str
    api_level: int
    target_sdk: int
    observed_at: str
    ingested_at: str
    collector_version: str = policy.COLLECTOR_VERSION
    schema_version: str = policy.SCHEMA_VERSION
    granted_permissions: tuple[str, ...] = ()
    declared_queries_packages: tuple[str, ...] = ()
    declared_queries_intents: tuple[str, ...] = ()
    requested_actions: tuple[str, ...] = ()
    compute_opt_in_granted: bool = False
    build_info: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        _require_uuid(self.tenant_id, "tenant_id")
        _require_uuid(self.device_id, "device_id")
        _require_uuid(self.enrollment_uuid, "enrollment_uuid")
        _require_uuid(self.source_id, "source_id")
        scope_err = policy.validate_profile_scope_binding(
            self.profile_scope, self.profile_id, self.enrollment
        )
        if scope_err is not None:
            raise WorkProfileContractError(
                scope_err,
                f"invalid scope binding ({self.profile_scope!r}, {self.profile_id!r}, {self.enrollment!r})",
            )
        if self.schema_version != policy.SCHEMA_VERSION:
            raise WorkProfileContractError(
                "unsupported_schema_version",
                f"schema_version must be {policy.SCHEMA_VERSION!r}, got {self.schema_version!r}",
            )
        if not isinstance(self.collector_version, str) or not self.collector_version.strip():
            raise WorkProfileContractError(
                "invalid_collector_version",
                "collector_version must be a non-empty string",
            )
        obs_dt = parse_utc_timestamp(self.observed_at, field_name="observed_at")
        ing_dt = parse_utc_timestamp(self.ingested_at, field_name="ingested_at")
        if obs_dt > ing_dt:
            raise WorkProfileContractError(
                "invalid_timestamp_order",
                f"observed_at ({self.observed_at}) cannot be later than ingested_at ({self.ingested_at})",
            )
        if self.compute_opt_in_granted:
            raise WorkProfileBoundaryError(
                "passive_phase1_violation",
                "passive discovery cannot grant compute participation without separate opt-in",
            )
        for action in self.requested_actions:
            if action in policy.FORBIDDEN_CONTROL_ACTIONS or capability_registry.is_passive_control(action):
                raise WorkProfileBoundaryError(
                    "passive_phase1_violation",
                    f"requested action {action!r} is forbidden in passive Phase 1",
                )


def package_from_dict(raw: Mapping[str, Any]) -> InstalledPackageRecord:
    """Validate and construct an InstalledPackageRecord from a mapping."""
    if not isinstance(raw, Mapping):
        raise WorkProfileContractError("invalid_package_record", "package entry must be an object")
    return InstalledPackageRecord(
        package_name=raw.get("package_name"),  # type: ignore[arg-type]
        profile_id=raw.get("profile_id"),  # type: ignore[arg-type]
        profile_scope=raw.get("profile_scope"),  # type: ignore[arg-type]
        version_code=raw.get("version_code"),  # type: ignore[arg-type]
        version_name=raw.get("version_name"),
        app_label=raw.get("app_label"),
        installer_package=raw.get("installer_package"),
        matches_intents=tuple(raw.get("matches_intents", ())),
        visibility_exempt=bool(raw.get("visibility_exempt", False)),
        raw_payload=raw.get("raw_payload"),
    )


def context_from_dict(raw: Mapping[str, Any]) -> ProfileScopeContext:
    """Validate and construct a ProfileScopeContext from a mapping."""
    if not isinstance(raw, Mapping):
        raise WorkProfileContractError("invalid_context", "context must be an object")
    return ProfileScopeContext(
        tenant_id=raw.get("tenant_id"),  # type: ignore[arg-type]
        device_id=raw.get("device_id"),  # type: ignore[arg-type]
        enrollment_uuid=raw.get("enrollment_uuid"),  # type: ignore[arg-type]
        source_id=raw.get("source_id"),  # type: ignore[arg-type]
        profile_scope=raw.get("profile_scope"),  # type: ignore[arg-type]
        profile_id=raw.get("profile_id"),  # type: ignore[arg-type]
        enrollment=raw.get("enrollment"),  # type: ignore[arg-type]
        api_level=raw.get("api_level"),  # type: ignore[arg-type]
        target_sdk=raw.get("target_sdk"),  # type: ignore[arg-type]
        observed_at=raw.get("observed_at"),  # type: ignore[arg-type]
        ingested_at=raw.get("ingested_at"),  # type: ignore[arg-type]
        collector_version=raw.get("collector_version", policy.COLLECTOR_VERSION),
        schema_version=raw.get("schema_version", policy.SCHEMA_VERSION),
        granted_permissions=tuple(raw.get("granted_permissions", ())),
        declared_queries_packages=tuple(raw.get("declared_queries_packages", ())),
        declared_queries_intents=tuple(raw.get("declared_queries_intents", ())),
        requested_actions=tuple(raw.get("requested_actions", ())),
        compute_opt_in_granted=bool(raw.get("compute_opt_in_granted", False)),
        build_info=raw.get("build_info"),
    )


def catalog_projection_leaks(projection: Mapping[str, Any]) -> list[str]:
    """Return any user_data-only key paths found inside a catalog projection."""
    leaks: list[str] = []

    def _walk(node: Any, prefix: str) -> None:
        if isinstance(node, Mapping):
            for key, val in node.items():
                key_str = str(key)
                path = f"{prefix}.{key_str}" if prefix else key_str
                if key_str in policy.USER_DATA_ONLY_LEAVES:
                    leaks.append(path)
                _walk(val, path)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{prefix}[{idx}]")

    _walk(projection, "")
    return sorted(set(leaks))


def catalog_projection(
    observations: Sequence[Mapping[str, Any]],
    *,
    build_info: Mapping[str, Any] | None = None,
    api_level: int = policy.PINNED_PLATFORM["api_level"],
) -> dict[str, Any]:
    """Emit catalog-safe hardware_catalog and software_catalog projections."""
    safe_build = {
        key: val
        for key, val in dict(build_info or {}).items()
        if key in capability_registry.BUILD_FIELDS
    }
    hardware_catalog = {
        "collection": "hardware_catalog",
        "platform": "android",
        "api_level": api_level,
        "build": safe_build,
    }

    seen_packages: set[tuple[str, int, str | None, str]] = set()
    software_entries: list[dict[str, Any]] = []
    for obs in observations:
        norm = obs["envelope"]["normalized_value"]
        key = (
            norm["package_name"],
            norm["version_code"],
            json.dumps(norm["version_name"], sort_keys=True),
            obs["raw_sha256"],
        )
        if key in seen_packages:
            continue
        seen_packages.add(key)
        entry: dict[str, Any] = {
            "ecosystem": "android_apk",
            "package_name": norm["package_name"],
            "version_code": norm["version_code"],
            "version_name": norm["version_name"],
            "version_name_state": norm["version_name_state"],
            "raw_sha256": obs["raw_sha256"],
        }
        if norm.get("app_label") is not None:
            entry["app_label"] = norm["app_label"]
        software_entries.append(entry)

    software_catalog = {
        "collection": "software_catalog",
        "ecosystem": "android_apk",
        "packages": software_entries,
    }
    projection = {
        "hardware_catalog": hardware_catalog,
        "software_catalog": software_catalog,
    }
    leaks = catalog_projection_leaks(projection)
    if leaks:
        raise WorkProfileBoundaryError(
            "catalog_boundary_leak",
            f"user_data-only field(s) leaked into catalog projection: {leaks}",
        )
    return projection


def _deterministic_observation_id(
    *,
    tenant_id: str,
    device_id: str,
    profile_scope: str,
    profile_id: int,
    enrollment_uuid: str,
    package_name: str,
    raw_sha256: str,
) -> str:
    seed = "|".join(
        (
            "uad:e11-wp04:obs",
            tenant_id,
            device_id,
            profile_scope,
            str(profile_id),
            enrollment_uuid,
            package_name,
            raw_sha256,
        )
    )
    return str(uuid.uuid5(uuid.NAMESPACE_URL, seed))


def _short_digest(raw_sha256: str) -> str:
    _, _, hex_part = raw_sha256.partition(":")
    return (hex_part or raw_sha256)[:16]


class WorkProfileInventoryStore:
    """In-memory profile-scoped Android inventory & revocation store."""

    def __init__(self) -> None:
        self._observations: list[dict[str, Any]] = []
        self._profile_states: dict[tuple[str, str, int], dict[str, Any]] = {}
        self._revoked_enrollments: dict[str, dict[str, Any]] = {}
        self._audit_log: list[dict[str, Any]] = []
        self._unsupported_inputs: list[dict[str, Any]] = []

    @property
    def audit_log(self) -> tuple[dict[str, Any], ...]:
        return tuple(copy.deepcopy(self._audit_log))

    @property
    def unsupported_inputs(self) -> tuple[dict[str, Any], ...]:
        return tuple(copy.deepcopy(self._unsupported_inputs))

    def _record_unsupported(self, code: str, detail: str) -> WorkProfileContractError:
        self._unsupported_inputs.append({"code": code, "detail": detail})
        return WorkProfileContractError(code, detail)

    def profile_state(self, *, tenant_id: str, device_id: str, profile_id: int) -> dict[str, Any] | None:
        state = self._profile_states.get((tenant_id, device_id, profile_id))
        return copy.deepcopy(state) if state is not None else None

    def ingest_profile_inventory(
        self,
        ctx: ProfileScopeContext,
        device_packages: Sequence[InstalledPackageRecord | Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Collect profile-scoped inventory into user_data while isolating other profiles."""
        if not isinstance(ctx, ProfileScopeContext):
            raise self._record_unsupported("invalid_context", "ctx must be a ProfileScopeContext")

        try:
            resolutions = capability_registry.resolve_all(
                api_level=ctx.api_level,
                target_sdk=ctx.target_sdk,
                permissions=ctx.granted_permissions,
                enrollment=ctx.enrollment,
            )
        except ValueError as exc:
            raise self._record_unsupported("invalid_platform_input", str(exc)) from exc

        parsed_packages: list[InstalledPackageRecord] = []
        for item in device_packages:
            if isinstance(item, InstalledPackageRecord):
                parsed_packages.append(item)
            else:
                try:
                    parsed_packages.append(package_from_dict(item))
                except WorkProfileContractError as exc:
                    self._unsupported_inputs.append({"code": exc.code, "detail": exc.detail})
                    raise

        # Fail closed if this work profile or its enrollment UUID has been removed/revoked.
        profile_key = (ctx.tenant_id, ctx.device_id, ctx.profile_id)
        existing_state = self._profile_states.get(profile_key)
        revoked_enrollment = self._revoked_enrollments.get(ctx.enrollment_uuid)
        obs_dt = parse_utc_timestamp(ctx.observed_at, field_name="observed_at")

        is_profile_removed = (
            existing_state is not None
            and existing_state["state"] == policy.PROFILE_STATE_REMOVED
            and obs_dt >= parse_utc_timestamp(existing_state["revoked_at"], field_name="revoked_at")
        )
        is_enrollment_revoked = (
            revoked_enrollment is not None
            and obs_dt >= parse_utc_timestamp(revoked_enrollment["revoked_at"], field_name="revoked_at")
        )
        if is_profile_removed or is_enrollment_revoked:
            rev_info = existing_state if is_profile_removed else revoked_enrollment
            assert rev_info is not None
            self._audit_log.append(
                {
                    "event": "collection_blocked_profile_removed",
                    "tenant_id": ctx.tenant_id,
                    "device_id": ctx.device_id,
                    "profile_scope": ctx.profile_scope,
                    "profile_id": ctx.profile_id,
                    "enrollment_uuid": ctx.enrollment_uuid,
                    "observed_at": ctx.observed_at,
                    "reason": "work_profile_removed",
                }
            )
            return {
                "status": "revoked",
                "reason": "work_profile_removed",
                "revoked_at": rev_info["revoked_at"],
                "revocation_reason": rev_info["revocation_reason"],
                "collection_performed": False,
                "profile_scope": ctx.profile_scope,
                "profile_id": ctx.profile_id,
                "enrollment_uuid": ctx.enrollment_uuid,
                "cross_profile_visibility": "unknown",
                "packages_collected_count": 0,
                "observations": [],
                "passive_discovery_only": True,
                "compute_opt_in_granted": False,
                "zero_device_control_commands": True,
            }

        # Partition strictly by profile_id and profile_scope.
        same_profile: list[InstalledPackageRecord] = []
        other_profile: list[InstalledPackageRecord] = []
        seen_names_in_profile: set[str] = set()
        for pkg in parsed_packages:
            if pkg.profile_id == ctx.profile_id and pkg.profile_scope == ctx.profile_scope:
                if pkg.package_name in seen_names_in_profile:
                    raise self._record_unsupported(
                        "duplicate_package_in_same_profile",
                        f"duplicate package_name {pkg.package_name!r} inside profile_id={ctx.profile_id}",
                    )
                seen_names_in_profile.add(pkg.package_name)
                same_profile.append(pkg)
            else:
                other_profile.append(pkg)

        query_all_res = resolutions["package_visibility_query_all"]
        queries_res = resolutions["package_visibility_queries"]
        if ctx.api_level < capability_registry.VISIBILITY_FILTER_API:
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

        declared_pkgs = set(ctx.declared_queries_packages)
        declared_intents = set(ctx.declared_queries_intents)
        eligible: list[InstalledPackageRecord] = []
        filtered_same_profile: list[str] = []
        for pkg in sorted(same_profile, key=lambda p: p.package_name):
            if not visibility_limited:
                eligible.append(pkg)
                continue
            if (
                pkg.package_name in declared_pkgs
                or bool(declared_intents.intersection(pkg.matches_intents))
                or pkg.visibility_exempt
            ):
                eligible.append(pkg)
            else:
                filtered_same_profile.append(pkg.package_name)

        omitted_restricted = sorted(
            cap
            for cap in policy.RESTRICTED_HARDWARE_IDENTIFIERS
            if resolutions[cap]["status"] == "restricted"
        )

        self._profile_states[profile_key] = {
            "tenant_id": ctx.tenant_id,
            "device_id": ctx.device_id,
            "profile_scope": ctx.profile_scope,
            "profile_id": ctx.profile_id,
            "enrollment_uuid": ctx.enrollment_uuid,
            "state": policy.PROFILE_STATE_ACTIVE,
            "last_observed_at": ctx.observed_at,
            "revoked_at": None,
            "revocation_reason": None,
            "revocation_signal": None,
        }

        emitted: list[dict[str, Any]] = []
        for pkg in eligible:
            raw_payload = pkg.raw_lineage_payload()
            raw_digest = pkg.raw_lineage_digest()
            obs_id = _deterministic_observation_id(
                tenant_id=ctx.tenant_id,
                device_id=ctx.device_id,
                profile_scope=ctx.profile_scope,
                profile_id=ctx.profile_id,
                enrollment_uuid=ctx.enrollment_uuid,
                package_name=pkg.package_name,
                raw_sha256=raw_digest,
            )
            source_record_id = (
                f"android-work-profile:{ctx.profile_scope}:{ctx.profile_id}:"
                f"{pkg.package_name}:{_short_digest(raw_digest)}"
            )
            scope_key = (
                f"{ctx.tenant_id}:{ctx.device_id}:{ctx.profile_scope}:"
                f"{ctx.profile_id}:{pkg.package_name}"
            )
            unverified = ["catalog_match", "cross_profile_visibility"]
            quality_reasons: list[str] = []
            if pkg.version_name is None:
                unverified.append("version_name")
                quality_reasons.append("version_name_unknown")
            if pkg.installer_package is None:
                unverified.append("installer_package")
                quality_reasons.append("installer_package_unknown")
            quality_state = "partial" if quality_reasons else "observed"

            normalized_value: dict[str, Any] = {
                "package_name": pkg.package_name,
                "version_code": pkg.version_code,
                "version_name": pkg.version_name,
                "version_name_state": pkg.version_name_state,
                "profile_scope": ctx.profile_scope,
                "profile_id": ctx.profile_id,
            }
            if pkg.app_label is not None:
                normalized_value["app_label"] = pkg.app_label

            envelope = {
                "source_id": ctx.source_id,
                "source_record_id": source_record_id,
                "device_id": ctx.device_id,
                "observation_id": obs_id,
                "observed_at": ctx.observed_at,
                "ingested_at": ctx.ingested_at,
                "collector_version": ctx.collector_version,
                "schema_version": ctx.schema_version,
                "raw_value": raw_payload,
                "normalized_value": normalized_value,
                "catalog_id": None,
                "match_confidence": None,
                "quality": {
                    "state": quality_state,
                    "reasons": quality_reasons,
                },
            }
            obs_record = {
                "collection": "user_data",
                "source": policy.SOURCE_NAME,
                "tenant_id": ctx.tenant_id,
                "device_id": ctx.device_id,
                "enrollment_uuid": ctx.enrollment_uuid,
                "profile_scope": ctx.profile_scope,
                "profile_id": ctx.profile_id,
                "enrollment": ctx.enrollment,
                "observation_id": obs_id,
                "source_record_id": source_record_id,
                "scope_key": scope_key,
                "package_name": pkg.package_name,
                "version_code": pkg.version_code,
                "version_name": pkg.version_name,
                "version_name_state": pkg.version_name_state,
                "app_label": pkg.app_label,
                "installer_package": pkg.installer_package,
                "raw_sha256": raw_digest,
                "scope_status": policy.OBSERVATION_STATUS_ACTIVE,
                "revoked": False,
                "valid_from": ctx.observed_at,
                "valid_to": None,
                "revoked_at": None,
                "revocation_reason": None,
                "revocation_signal": None,
                "cross_profile_visibility": "unknown",
                "omitted_restricted_fields": omitted_restricted,
                "unverified_fields": unverified,
                "envelope": envelope,
                "passive_discovery_only": True,
                "compute_opt_in_granted": False,
                "zero_device_control_commands": True,
            }
            self._observations.append(obs_record)
            emitted.append(copy.deepcopy(obs_record))

        projections = catalog_projection(
            emitted,
            build_info=ctx.build_info,
            api_level=ctx.api_level,
        )

        self._audit_log.append(
            {
                "event": "collection_completed",
                "tenant_id": ctx.tenant_id,
                "device_id": ctx.device_id,
                "profile_scope": ctx.profile_scope,
                "profile_id": ctx.profile_id,
                "enrollment_uuid": ctx.enrollment_uuid,
                "observed_at": ctx.observed_at,
                "packages_collected": len(emitted),
                "cross_profile_excluded": len(other_profile),
                "visibility_limited": visibility_limited,
            }
        )

        return {
            "status": "collected",
            "collection_performed": True,
            "pinned_platform": dict(policy.PINNED_PLATFORM),
            "tenant_id": ctx.tenant_id,
            "device_id": ctx.device_id,
            "enrollment_uuid": ctx.enrollment_uuid,
            "profile_scope": ctx.profile_scope,
            "profile_id": ctx.profile_id,
            "enrollment": ctx.enrollment,
            "visibility_limited": visibility_limited,
            "visibility_mode": visibility_mode,
            "visibility_reason": visibility_reason,
            "cross_profile_visibility": "unknown",
            "cross_profile_excluded_count": len(other_profile),
            "filtered_same_profile_count": len(filtered_same_profile),
            "omitted_restricted_fields": omitted_restricted,
            "packages_collected_count": len(emitted),
            "observations": emitted,
            "hardware_catalog_projection": projections["hardware_catalog"],
            "software_catalog_projection": projections["software_catalog"],
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
        }

    def revoke_work_profile(
        self,
        *,
        tenant_id: str,
        device_id: str,
        profile_id: int,
        revoked_at: str,
        reason: str,
        signal: str = "ACTION_MANAGED_PROFILE_REMOVED",
    ) -> dict[str, Any]:
        """Invalidate ONLY the specified work profile scope on profile removal."""
        _require_uuid(tenant_id, "tenant_id")
        _require_uuid(device_id, "device_id")
        if isinstance(profile_id, bool) or not isinstance(profile_id, int) or profile_id < 0:
            raise self._record_unsupported(
                "invalid_profile_id",
                f"profile_id must be integer >= 0, got {profile_id!r}",
            )
        if profile_id == policy.PRIMARY_PERSONAL_PROFILE_ID:
            raise self._record_unsupported(
                "personal_profile_not_revocable_by_work_removal",
                "work-profile removal cannot invalidate personal profile_id=0",
            )
        parse_utc_timestamp(revoked_at, field_name="revoked_at")
        if not isinstance(reason, str) or not reason.strip():
            raise self._record_unsupported(
                "invalid_revocation_reason",
                "revocation reason must be a non-empty string",
            )
        if signal not in policy.ALLOWED_REVOCATION_SIGNALS:
            raise self._record_unsupported(
                "unsupported_revocation_signal",
                f"signal {signal!r} is not an allowed passive revocation signal",
            )

        profile_key = (tenant_id, device_id, profile_id)
        existing_state = self._profile_states.get(profile_key)
        if existing_state is not None and existing_state["profile_scope"] == policy.PROFILE_PERSONAL:
            raise self._record_unsupported(
                "personal_profile_not_revocable_by_work_removal",
                "target profile is personal and cannot be revoked via work-profile removal",
            )

        invalidated_ids: list[str] = []
        preserved_personal_count = 0
        revoked_enrollments: set[str] = set()
        if existing_state is not None and existing_state.get("enrollment_uuid"):
            revoked_enrollments.add(existing_state["enrollment_uuid"])

        for obs in self._observations:
            if obs["tenant_id"] != tenant_id or obs["device_id"] != device_id:
                continue
            if obs["profile_scope"] == policy.PROFILE_PERSONAL:
                if obs["scope_status"] == policy.OBSERVATION_STATUS_ACTIVE:
                    preserved_personal_count += 1
                continue
            if obs["profile_scope"] == policy.PROFILE_WORK and obs["profile_id"] == profile_id:
                revoked_enrollments.add(obs["enrollment_uuid"])
                if obs["scope_status"] == policy.OBSERVATION_STATUS_ACTIVE:
                    obs["scope_status"] = policy.OBSERVATION_STATUS_INVALIDATED
                    obs["revoked"] = True
                    obs["valid_to"] = revoked_at
                    obs["revoked_at"] = revoked_at
                    obs["revocation_reason"] = reason
                    obs["revocation_signal"] = signal
                invalidated_ids.append(obs["observation_id"])

        for enrollment_uuid in revoked_enrollments:
            self._revoked_enrollments[enrollment_uuid] = {
                "tenant_id": tenant_id,
                "device_id": device_id,
                "profile_id": profile_id,
                "revoked_at": revoked_at,
                "revocation_reason": reason,
                "revocation_signal": signal,
            }

        self._profile_states[profile_key] = {
            "tenant_id": tenant_id,
            "device_id": device_id,
            "profile_scope": policy.PROFILE_WORK,
            "profile_id": profile_id,
            "enrollment_uuid": (
                existing_state["enrollment_uuid"] if existing_state is not None else None
            ),
            "state": policy.PROFILE_STATE_REMOVED,
            "revoked_at": revoked_at,
            "revocation_reason": reason,
            "revocation_signal": signal,
        }

        self._audit_log.append(
            {
                "event": "work_profile_revoked",
                "tenant_id": tenant_id,
                "device_id": device_id,
                "profile_id": profile_id,
                "revoked_at": revoked_at,
                "reason": reason,
                "signal": signal,
                "invalidated_count": len(invalidated_ids),
                "preserved_personal_count": preserved_personal_count,
                "zero_device_control_commands": True,
            }
        )

        return {
            "status": "revoked",
            "tenant_id": tenant_id,
            "device_id": device_id,
            "profile_scope": policy.PROFILE_WORK,
            "profile_id": profile_id,
            "revoked_at": revoked_at,
            "reason": reason,
            "signal": signal,
            "invalidated_observation_ids": invalidated_ids,
            "invalidated_count": len(invalidated_ids),
            "preserved_personal_count": preserved_personal_count,
            "historical_records_preserved": True,
            "zero_device_control_commands": True,
        }

    def query_observations(
        self,
        *,
        tenant_id: str,
        device_id: str | None = None,
        profile_scope: str | None = None,
        profile_id: int | None = None,
        package_name: str | None = None,
        include_invalidated: bool = False,
    ) -> list[dict[str, Any]]:
        """Query tenant-scoped observations; excludes invalidated records by default."""
        _require_uuid(tenant_id, "tenant_id")
        if device_id is not None:
            _require_uuid(device_id, "device_id")
        if profile_scope is not None and profile_scope not in policy.PROFILE_SCOPES:
            raise WorkProfileContractError(
                "unsupported_profile_scope",
                f"profile_scope {profile_scope!r} is unsupported",
            )

        results: list[dict[str, Any]] = []
        for obs in self._observations:
            if obs["tenant_id"] != tenant_id:
                continue
            if device_id is not None and obs["device_id"] != device_id:
                continue
            if profile_scope is not None and obs["profile_scope"] != profile_scope:
                continue
            if profile_id is not None and obs["profile_id"] != profile_id:
                continue
            if package_name is not None and obs["package_name"] != package_name:
                continue
            if not include_invalidated and obs["scope_status"] != policy.OBSERVATION_STATUS_ACTIVE:
                continue
            results.append(copy.deepcopy(obs))
        return results


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic work-profile fixture JSON."""
    source = Path(path)
    try:
        raw_text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise WorkProfileContractError("fixture_read_error", f"{source}: {exc}") from exc
    try:
        document = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise WorkProfileContractError("fixture_json_error", f"{source}: {exc}") from exc
    return validate_fixture(document)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate synthetic fixture structure, markers, and case coverage."""
    if not isinstance(document, Mapping):
        raise WorkProfileContractError("invalid_fixture", "fixture must be an object")
    missing = FIXTURE_REQUIRED_FIELDS - set(document)
    if missing:
        raise WorkProfileContractError(
            "missing_fixture_fields", f"fixture missing fields: {sorted(missing)}"
        )
    if document["synthetic"] is not True:
        raise WorkProfileContractError("non_synthetic_fixture", "fixture synthetic flag must be true")
    if document["pinned_platform"] != policy.PINNED_PLATFORM:
        raise WorkProfileContractError(
            "pinned_platform_mismatch", "pinned_platform must match Android 15 (API 35)"
        )
    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise WorkProfileContractError("empty_cases", "fixture cases must be a non-empty list")
    seen_ids: set[str] = set()
    for index, case in enumerate(cases):
        if not isinstance(case, Mapping):
            raise WorkProfileContractError("invalid_case", f"cases[{index}] must be an object")
        c_missing = CASE_REQUIRED_FIELDS - set(case)
        if c_missing:
            raise WorkProfileContractError(
                "missing_case_fields", f"cases[{index}] missing fields: {sorted(c_missing)}"
            )
        case_id = case["id"]
        if not isinstance(case_id, str) or not _CASE_ID_RE.fullmatch(case_id):
            raise WorkProfileContractError("invalid_case_id", f"cases[{index}].id must be kebab-case")
        if case_id in seen_ids:
            raise WorkProfileContractError("duplicate_case_id", f"duplicate case id {case_id!r}")
        seen_ids.add(case_id)
    return dict(document)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture replay cases as a Markdown table."""
    lines = [
        "| case | kind | tags | summary |",
        "| --- | --- | --- | --- |",
    ]
    for case in fixture["cases"]:
        tags = ", ".join(case["tags"])
        summary = case.get("summary", "")
        lines.append(f"| `{case['id']}` | `{case['kind']}` | `{tags}` | {summary} |")
    return "\n".join(lines)
