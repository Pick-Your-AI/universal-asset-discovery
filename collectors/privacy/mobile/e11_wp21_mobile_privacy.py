"""Mobile pre-upload payload minimization, upload gate, and erase handoff engine.

Implements UAD-E11-WP21-T01 (#844) using Python 3.12+ standard library only
(100% offline, synthetic data only).

Core invariants:
1. Pre-upload minimization drops restricted identifiers, personal apps,
   out-of-scope profiles, and unallowlisted fields BEFORE staging or upload
   (``post_upload_masking_used=False``).
2. Hard upload boundary gate (``validate_upload_payload_boundary``) fails closed
   if any restricted identifier, personal app, out-of-scope profile, unknown
   key, or masking placeholder appears in an upload candidate.
3. Consent scope is explicit (``ConsentScope``) and re-verified ahead of
   cached upload flush; revoking or expiring consent ahead of cached upload
   blocks upload (zero uploaded records), purges the local cache, and emits
   an explicit ``EraseHandoffReceipt`` (``pending_backend_ack`` ->
   ``acknowledged``) plus a payload-free audit tombstone.
4. Enforces Android API 30+ package visibility via
   ``collectors/android/platform/capability_registry.py`` (pinned Android 15 /
   API 35) and Apple BYOD / sandbox boundaries (iOS 18.0 / iPadOS 18.0).
5. Enforces PostgreSQL three-collection separation (``user_data`` vs
   ``hardware_catalog`` and ``software_catalog``), canonical
   ``schemas/observations/v1.json`` envelopes, SHA-256 lineage, explicit
   ``unverified_fields``, and ADR 0002 passive-only rules.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass
from datetime import datetime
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
    "e11_wp21_mobile_privacy_policy",
    HERE / "e11_wp21_mobile_privacy_policy.py",
)
capability_registry = _load_module(
    "e11_wp21_dep_android_capability_registry",
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py",
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_PACKAGE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_-]+)+$")
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

FIXTURE_REQUIRED_FIELDS = frozenset(
    {
        "contract",
        "work_item",
        "issue",
        "synthetic",
        "contains_real_pii_or_serials",
        "pinned_platforms",
        "identities",
        "cases",
    }
)
CASE_REQUIRED_FIELDS = frozenset({"id", "kind", "tags", "summary"})


class MobilePrivacyContractError(ValueError):
    """Raised when an input, consent, profile, or erase handoff violates contract."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class MobilePrivacyBoundaryError(MobilePrivacyContractError):
    """Raised when upload gate, three-collection, tenant, or passive-only rules fail."""


def parse_utc_timestamp(value: Any, *, field_name: str = "timestamp") -> datetime:
    """Strictly parse an ISO-8601 UTC timestamp ending in Z."""
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise MobilePrivacyContractError(
            "invalid_timestamp",
            f"{field_name} must be an ISO-8601 UTC timestamp ending in Z, got {value!r}",
        )
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MobilePrivacyContractError(
            "invalid_timestamp",
            f"{field_name} is not a valid calendar timestamp: {value!r}",
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise MobilePrivacyContractError(
            "invalid_timestamp",
            f"{field_name} must use UTC offset Z, got {value!r}",
        )
    return parsed


def _require_uuid(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise MobilePrivacyContractError(
            "invalid_uuid",
            f"{field_name} must be a lowercase UUID, got {value!r}",
        )
    return value


def _require_non_empty_str(value: Any, field_name: str, code: str = "invalid_string") -> str:
    if not isinstance(value, str) or not value.strip():
        raise MobilePrivacyContractError(code, f"{field_name} must be a non-empty string")
    return value


def _has_masking_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip() in policy.MASKING_PLACEHOLDERS
    if isinstance(value, Mapping):
        return any(_has_masking_placeholder(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_masking_placeholder(item) for item in value)
    return False


def _short_digest(digest: str) -> str:
    _, _, hex_part = digest.partition(":")
    return (hex_part or digest)[:16]


def _deterministic_uuid(namespace_prefix: str, *parts: str) -> str:
    seed = "|".join((namespace_prefix, *parts))
    return str(uuid.uuid5(uuid.NAMESPACE_URL, seed))


def _validate_profile_target(
    platform: str,
    enrollment_mode: str,
    profile_scope: str,
    profile_id: int | str,
) -> None:
    if platform not in policy.SUPPORTED_PLATFORMS:
        raise MobilePrivacyContractError(
            "unsupported_platform",
            f"platform {platform!r} is not supported",
        )
    if profile_scope in policy.OUT_OF_SCOPE_PROFILE_SCOPES:
        raise MobilePrivacyBoundaryError(
            "out_of_scope_profile_rejected",
            f"profile_scope {profile_scope!r} is out of scope for mobile upload",
        )
    if profile_scope not in policy.ALLOWED_TARGET_PROFILE_SCOPES:
        raise MobilePrivacyContractError(
            "unsupported_profile_scope",
            f"profile_scope {profile_scope!r} is unsupported",
        )
    allowed_enrollments = policy.ALLOWED_ENROLLMENT_MODES_BY_PLATFORM[platform].get(
        profile_scope, frozenset()
    )
    if enrollment_mode not in allowed_enrollments:
        raise MobilePrivacyContractError(
            "unsupported_enrollment_mode",
            f"enrollment_mode {enrollment_mode!r} is invalid for {platform}/{profile_scope}",
        )
    if profile_scope == policy.PROFILE_WORK:
        if isinstance(profile_id, bool) or not isinstance(profile_id, int):
            raise MobilePrivacyContractError(
                "invalid_profile_id",
                f"work profile_id must be integer >= 1, got {profile_id!r}",
            )
        if profile_id < 1:
            raise MobilePrivacyBoundaryError(
                "out_of_scope_profile_rejected",
                f"profile_id={profile_id} is personal/invalid for work upload",
            )
    elif profile_scope in (policy.PROFILE_MANAGED_BYOD, policy.PROFILE_SUPERVISED_MANAGED):
        if profile_id != "managed":
            raise MobilePrivacyBoundaryError(
                "out_of_scope_profile_rejected",
                f"{profile_scope} requires profile_id='managed', got {profile_id!r}",
            )
    elif profile_scope == policy.PROFILE_SELF_APP_ONLY:
        if profile_id != "self":
            raise MobilePrivacyBoundaryError(
                "out_of_scope_profile_rejected",
                f"self_app_only requires profile_id='self', got {profile_id!r}",
            )


@dataclass(frozen=True)
class ConsentScope:
    """Explicit consent grant/revocation record governing mobile pre-upload."""

    consent_id: str
    tenant_id: str
    device_id: str
    enrollment_uuid: str
    purpose: str
    allowed_scopes: tuple[str, ...]
    allowed_profile_scopes: tuple[str, ...]
    allowed_profile_ids: tuple[int | str, ...]
    granted_at: str
    status: str = policy.CONSENT_STATUS_GRANTED
    expires_at: str | None = None
    revoked_at: str | None = None
    revocation_reason: str | None = None
    allow_personal_apps: bool = False
    compute_opt_in_granted: bool = False

    def __post_init__(self) -> None:
        _require_uuid(self.consent_id, "consent_id")
        _require_uuid(self.tenant_id, "tenant_id")
        _require_uuid(self.device_id, "device_id")
        _require_uuid(self.enrollment_uuid, "enrollment_uuid")
        if self.purpose not in policy.ALLOWED_CONSENT_PURPOSES:
            raise MobilePrivacyContractError(
                "consent_purpose_mismatch",
                f"consent purpose {self.purpose!r} is not allowed for passive mobile discovery",
            )
        if self.allow_personal_apps:
            raise MobilePrivacyBoundaryError(
                "personal_apps_upload_forbidden",
                "consent cannot authorize uploading personal applications",
            )
        if self.compute_opt_in_granted:
            raise MobilePrivacyBoundaryError(
                "passive_phase1_violation",
                "passive discovery consent cannot grant compute participation without separate opt-in",
            )
        if not self.allowed_scopes or not set(self.allowed_scopes).issubset(
            policy.ALLOWED_CONSENT_SCOPES
        ):
            raise MobilePrivacyContractError(
                "invalid_consent_scope",
                f"allowed_scopes {self.allowed_scopes!r} must be a non-empty subset of {sorted(policy.ALLOWED_CONSENT_SCOPES)}",
            )
        if not self.allowed_profile_scopes:
            raise MobilePrivacyContractError(
                "invalid_consent_scope",
                "allowed_profile_scopes must be non-empty",
            )
        for p_scope in self.allowed_profile_scopes:
            if p_scope in policy.OUT_OF_SCOPE_PROFILE_SCOPES:
                raise MobilePrivacyBoundaryError(
                    "out_of_scope_profile_rejected",
                    f"consent cannot target out-of-scope profile {p_scope!r}",
                )
            if p_scope not in policy.ALLOWED_TARGET_PROFILE_SCOPES:
                raise MobilePrivacyContractError(
                    "unsupported_profile_scope",
                    f"unknown profile_scope {p_scope!r} in consent",
                )
        if not self.allowed_profile_ids:
            raise MobilePrivacyContractError(
                "invalid_consent_scope",
                "allowed_profile_ids must be non-empty",
            )
        if self.status not in policy.CONSENT_STATUSES:
            raise MobilePrivacyContractError(
                "invalid_consent_status",
                f"status {self.status!r} is invalid",
            )
        granted_dt = parse_utc_timestamp(self.granted_at, field_name="granted_at")
        if self.expires_at is not None:
            exp_dt = parse_utc_timestamp(self.expires_at, field_name="expires_at")
            if exp_dt <= granted_dt:
                raise MobilePrivacyContractError(
                    "invalid_consent_window",
                    "expires_at must be later than granted_at",
                )
        if self.status in (policy.CONSENT_STATUS_REVOKED, policy.CONSENT_STATUS_WITHDRAWN):
            if self.revoked_at is None:
                raise MobilePrivacyContractError(
                    "missing_revoked_at",
                    f"revoked_at is required when consent status is {self.status!r}",
                )
            parse_utc_timestamp(self.revoked_at, field_name="revoked_at")
        elif self.revoked_at is not None:
            parse_utc_timestamp(self.revoked_at, field_name="revoked_at")


@dataclass(frozen=True)
class MobileCollectionContext:
    """Execution context for one mobile pre-upload minimization pass."""

    tenant_id: str
    device_id: str
    enrollment_uuid: str
    source_id: str
    consent_id: str
    platform: str
    os_version: str
    enrollment_mode: str
    target_profile_scope: str
    target_profile_id: int | str
    requested_scopes: tuple[str, ...]
    observed_at: str
    ingested_at: str
    api_level: int | None = None
    target_sdk: int | None = None
    collector_version: str = policy.COLLECTOR_VERSION
    schema_version: str = policy.SCHEMA_VERSION
    granted_permissions: tuple[str, ...] = ()
    declared_queries_packages: tuple[str, ...] = ()
    declared_queries_intents: tuple[str, ...] = ()
    requested_actions: tuple[str, ...] = ()
    allow_personal_apps: bool = False
    compute_opt_in_granted: bool = False

    def __post_init__(self) -> None:
        _require_uuid(self.tenant_id, "tenant_id")
        _require_uuid(self.device_id, "device_id")
        _require_uuid(self.enrollment_uuid, "enrollment_uuid")
        _require_uuid(self.source_id, "source_id")
        _require_uuid(self.consent_id, "consent_id")
        _require_non_empty_str(self.os_version, "os_version")
        _validate_profile_target(
            self.platform,
            self.enrollment_mode,
            self.target_profile_scope,
            self.target_profile_id,
        )
        if self.platform == "android":
            for name, val in (("api_level", self.api_level), ("target_sdk", self.target_sdk)):
                if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                    raise MobilePrivacyContractError(
                        "invalid_platform_input",
                        f"android {name} must be integer >= 1, got {val!r}",
                    )
        if self.schema_version != policy.SCHEMA_VERSION:
            raise MobilePrivacyContractError(
                "unsupported_schema_version",
                f"schema_version must be {policy.SCHEMA_VERSION!r}",
            )
        _require_non_empty_str(self.collector_version, "collector_version")
        if not self.requested_scopes or not set(self.requested_scopes).issubset(
            policy.ALLOWED_CONSENT_SCOPES
        ):
            raise MobilePrivacyContractError(
                "invalid_requested_scope",
                f"requested_scopes {self.requested_scopes!r} is invalid",
            )
        obs_dt = parse_utc_timestamp(self.observed_at, field_name="observed_at")
        ing_dt = parse_utc_timestamp(self.ingested_at, field_name="ingested_at")
        if obs_dt > ing_dt:
            raise MobilePrivacyContractError(
                "invalid_timestamp_order",
                f"observed_at ({self.observed_at}) cannot be later than ingested_at ({self.ingested_at})",
            )
        if self.allow_personal_apps:
            raise MobilePrivacyBoundaryError(
                "personal_apps_upload_forbidden",
                "mobile payload policy forbids uploading personal applications",
            )
        if self.compute_opt_in_granted:
            raise MobilePrivacyBoundaryError(
                "passive_phase1_violation",
                "passive discovery cannot grant compute participation without separate opt-in",
            )
        for action in self.requested_actions:
            if action in policy.FORBIDDEN_CONTROL_ACTIONS or capability_registry.is_passive_control(
                action
            ):
                raise MobilePrivacyBoundaryError(
                    "passive_phase1_violation",
                    f"requested action {action!r} is forbidden in passive Phase 1",
                )


def consent_from_dict(raw: Mapping[str, Any]) -> ConsentScope:
    if not isinstance(raw, Mapping):
        raise MobilePrivacyContractError("invalid_consent", "consent must be an object")
    return ConsentScope(
        consent_id=raw.get("consent_id"),  # type: ignore[arg-type]
        tenant_id=raw.get("tenant_id"),  # type: ignore[arg-type]
        device_id=raw.get("device_id"),  # type: ignore[arg-type]
        enrollment_uuid=raw.get("enrollment_uuid"),  # type: ignore[arg-type]
        purpose=raw.get("purpose"),  # type: ignore[arg-type]
        allowed_scopes=tuple(raw.get("allowed_scopes", ())),
        allowed_profile_scopes=tuple(raw.get("allowed_profile_scopes", ())),
        allowed_profile_ids=tuple(raw.get("allowed_profile_ids", ())),
        granted_at=raw.get("granted_at"),  # type: ignore[arg-type]
        status=raw.get("status", policy.CONSENT_STATUS_GRANTED),
        expires_at=raw.get("expires_at"),
        revoked_at=raw.get("revoked_at"),
        revocation_reason=raw.get("revocation_reason"),
        allow_personal_apps=bool(raw.get("allow_personal_apps", False)),
        compute_opt_in_granted=bool(raw.get("compute_opt_in_granted", False)),
    )


def context_from_dict(raw: Mapping[str, Any]) -> MobileCollectionContext:
    if not isinstance(raw, Mapping):
        raise MobilePrivacyContractError("invalid_context", "context must be an object")
    return MobileCollectionContext(
        tenant_id=raw.get("tenant_id"),  # type: ignore[arg-type]
        device_id=raw.get("device_id"),  # type: ignore[arg-type]
        enrollment_uuid=raw.get("enrollment_uuid"),  # type: ignore[arg-type]
        source_id=raw.get("source_id"),  # type: ignore[arg-type]
        consent_id=raw.get("consent_id"),  # type: ignore[arg-type]
        platform=raw.get("platform"),  # type: ignore[arg-type]
        os_version=raw.get("os_version"),  # type: ignore[arg-type]
        enrollment_mode=raw.get("enrollment_mode"),  # type: ignore[arg-type]
        target_profile_scope=raw.get("target_profile_scope"),  # type: ignore[arg-type]
        target_profile_id=raw.get("target_profile_id"),  # type: ignore[arg-type]
        requested_scopes=tuple(raw.get("requested_scopes", ())),
        observed_at=raw.get("observed_at"),  # type: ignore[arg-type]
        ingested_at=raw.get("ingested_at"),  # type: ignore[arg-type]
        api_level=raw.get("api_level"),
        target_sdk=raw.get("target_sdk"),
        collector_version=raw.get("collector_version", policy.COLLECTOR_VERSION),
        schema_version=raw.get("schema_version", policy.SCHEMA_VERSION),
        granted_permissions=tuple(raw.get("granted_permissions", ())),
        declared_queries_packages=tuple(raw.get("declared_queries_packages", ())),
        declared_queries_intents=tuple(raw.get("declared_queries_intents", ())),
        requested_actions=tuple(raw.get("requested_actions", ())),
        allow_personal_apps=bool(raw.get("allow_personal_apps", False)),
        compute_opt_in_granted=bool(raw.get("compute_opt_in_granted", False)),
    )


def evaluate_consent_for_time(
    consent: ConsentScope | None,
    *,
    tenant_id: str,
    device_id: str,
    enrollment_uuid: str,
    consent_id: str,
    requested_scopes: Sequence[str],
    target_profile_scope: str,
    target_profile_id: int | str,
    at_timestamp: str,
) -> tuple[bool, str | None]:
    """Check whether consent is active and covers identity, scope, and profile at timestamp."""
    if consent is None:
        return False, "consent_missing"
    if (
        consent.consent_id != consent_id
        or consent.tenant_id != tenant_id
        or consent.device_id != device_id
        or consent.enrollment_uuid != enrollment_uuid
    ):
        return False, "consent_identity_mismatch"
    if consent.status in (policy.CONSENT_STATUS_REVOKED, policy.CONSENT_STATUS_WITHDRAWN):
        return False, "consent_revoked"
    if consent.status == policy.CONSENT_STATUS_EXPIRED:
        return False, "consent_expired"

    at_dt = parse_utc_timestamp(at_timestamp, field_name="at_timestamp")
    granted_dt = parse_utc_timestamp(consent.granted_at, field_name="granted_at")
    if at_dt < granted_dt:
        return False, "consent_not_yet_effective"
    if consent.revoked_at is not None:
        rev_dt = parse_utc_timestamp(consent.revoked_at, field_name="revoked_at")
        if at_dt >= rev_dt:
            return False, "consent_revoked"
    if consent.expires_at is not None:
        exp_dt = parse_utc_timestamp(consent.expires_at, field_name="expires_at")
        if at_dt >= exp_dt:
            return False, "consent_expired"
    if not set(requested_scopes).issubset(set(consent.allowed_scopes)):
        return False, "consent_scope_missing"
    if (
        target_profile_scope not in consent.allowed_profile_scopes
        or target_profile_id not in consent.allowed_profile_ids
    ):
        return False, "consent_profile_out_of_scope"
    return True, None


def _is_personal_app_entry(entry: Mapping[str, Any], target_profile_scope: str) -> bool:
    if bool(entry.get("is_personal", False)):
        return True
    ownership = str(entry.get("ownership", "")).strip().lower()
    if ownership in {"personal", "unmanaged"}:
        return True
    mgmt_scope = str(entry.get("management_scope", "")).strip().lower()
    if mgmt_scope in {"personal", "unmanaged"}:
        return True
    entry_scope = str(entry.get("profile_scope", "")).strip().lower()
    if entry_scope == policy.PROFILE_PERSONAL:
        return True
    if target_profile_scope in (policy.PROFILE_MANAGED_BYOD, policy.PROFILE_SUPERVISED_MANAGED):
        if entry.get("is_managed") is False or entry.get("managed") is False:
            return True
    return False


def _scan_nested_dict_drops(
    mapping: Mapping[str, Any],
    *,
    dropped_restricted: set[str],
    dropped_unknown: set[str],
) -> None:
    for key, val in mapping.items():
        key_str = str(key)
        if policy.is_restricted_identifier_key(key_str):
            dropped_restricted.add(key_str)
        elif isinstance(val, Mapping):
            _scan_nested_dict_drops(
                val,
                dropped_restricted=dropped_restricted,
                dropped_unknown=dropped_unknown,
            )
        else:
            dropped_unknown.add(key_str)


def validate_upload_payload_boundary(payload: Mapping[str, Any]) -> None:
    """Hard upload-boundary gate: reject any forbidden, personal, out-of-scope, or masked field."""
    if not isinstance(payload, Mapping):
        raise MobilePrivacyBoundaryError(
            "invalid_upload_payload",
            "upload payload must be an object",
        )

    for key in payload:
        key_str = str(key)
        norm_key = policy.normalize_identifier_key(key_str)
        if policy.is_restricted_identifier_key(key_str):
            raise MobilePrivacyBoundaryError(
                "forbidden_field_in_upload_payload",
                f"restricted identifier {key_str!r} cannot cross upload boundary",
            )
        if norm_key in policy.PERSONAL_APP_COLLECTION_KEYS:
            raise MobilePrivacyBoundaryError(
                "personal_app_in_upload_payload",
                f"personal app collection {key_str!r} cannot cross upload boundary",
            )
        if norm_key in policy.OUT_OF_SCOPE_PROFILE_COLLECTION_KEYS:
            raise MobilePrivacyBoundaryError(
                "out_of_scope_profile_in_upload_payload",
                f"out-of-scope profile field {key_str!r} cannot cross upload boundary",
            )
        if key_str not in policy.ALLOWED_TOP_LEVEL_UPLOAD_FIELDS:
            raise MobilePrivacyBoundaryError(
                "forbidden_field_in_upload_payload",
                f"unallowlisted field {key_str!r} cannot cross upload boundary",
            )

    if _has_masking_placeholder(payload):
        raise MobilePrivacyBoundaryError(
            "masking_placeholder_in_upload_payload",
            "post-upload masking placeholders are forbidden; drop fields pre-upload",
        )

    profile_scope = payload.get("profile_scope")
    profile_id = payload.get("profile_id")
    if profile_scope in policy.OUT_OF_SCOPE_PROFILE_SCOPES or (
        profile_scope == policy.PROFILE_WORK and (not isinstance(profile_id, int) or profile_id < 1)
    ):
        raise MobilePrivacyBoundaryError(
            "out_of_scope_profile_in_upload_payload",
            f"out-of-scope target profile ({profile_scope!r}, {profile_id!r})",
        )

    model_meta = payload.get("model_metadata")
    if model_meta is not None:
        if not isinstance(model_meta, Mapping):
            raise MobilePrivacyBoundaryError("invalid_upload_payload", "model_metadata must be object")
        for key in model_meta:
            key_str = str(key)
            if policy.is_restricted_identifier_key(key_str) or (
                key_str not in policy.ALLOWED_MODEL_METADATA_FIELDS
            ):
                raise MobilePrivacyBoundaryError(
                    "forbidden_field_in_upload_payload",
                    f"forbidden model_metadata field {key_str!r}",
                )

    vis = payload.get("visibility_summary")
    if vis is not None:
        if not isinstance(vis, Mapping):
            raise MobilePrivacyBoundaryError(
                "invalid_upload_payload", "visibility_summary must be object"
            )
        for key in vis:
            if str(key) not in policy.ALLOWED_VISIBILITY_SUMMARY_FIELDS:
                raise MobilePrivacyBoundaryError(
                    "forbidden_field_in_upload_payload",
                    f"forbidden visibility_summary field {key!r}",
                )

    packages = payload.get("packages")
    if packages is not None:
        if not isinstance(packages, Sequence) or isinstance(packages, (str, bytes)):
            raise MobilePrivacyBoundaryError("invalid_upload_payload", "packages must be list")
        for pkg in packages:
            if not isinstance(pkg, Mapping):
                raise MobilePrivacyBoundaryError("invalid_upload_payload", "package item must be object")
            for key in pkg:
                key_str = str(key)
                if policy.is_restricted_identifier_key(key_str) or (
                    key_str not in policy.ALLOWED_PACKAGE_FIELDS
                ):
                    raise MobilePrivacyBoundaryError(
                        "forbidden_field_in_upload_payload",
                        f"forbidden package field {key_str!r}",
                    )
            if _is_personal_app_entry(pkg, str(profile_scope)):
                raise MobilePrivacyBoundaryError(
                    "personal_app_in_upload_payload",
                    f"personal app {pkg.get('package_name')!r} cannot cross upload boundary",
                )
            if pkg.get("profile_scope") != profile_scope or pkg.get("profile_id") != profile_id:
                raise MobilePrivacyBoundaryError(
                    "out_of_scope_profile_in_upload_payload",
                    f"package profile ({pkg.get('profile_scope')!r}, {pkg.get('profile_id')!r}) "
                    f"does not match target ({profile_scope!r}, {profile_id!r})",
                )


def catalog_projection_leaks(projection: Mapping[str, Any]) -> list[str]:
    """Return any user_data-only or restricted-identifier paths in a catalog projection."""
    leaks: list[str] = []

    def _walk(node: Any, prefix: str) -> None:
        if isinstance(node, Mapping):
            for key, val in node.items():
                key_str = str(key)
                path = f"{prefix}.{key_str}" if prefix else key_str
                if key_str in policy.USER_DATA_ONLY_LEAVES or policy.is_restricted_identifier_key(
                    key_str
                ):
                    leaks.append(path)
                _walk(val, path)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{prefix}[{idx}]")

    _walk(projection, "")
    return sorted(set(leaks))


def catalog_projection(minimized_payload: Mapping[str, Any]) -> dict[str, Any]:
    """Build hardware_catalog and software_catalog projections from a minimized payload."""
    validate_upload_payload_boundary(minimized_payload)

    model_meta = dict(minimized_payload.get("model_metadata") or {})
    hardware_catalog = {
        "collection": "hardware_catalog",
        "platform": minimized_payload["platform"],
        "os_version": minimized_payload["os_version"],
        "hardware_revision": "unknown",
        "hardware_revision_guessed": False,
        "product": model_meta,
        "catalog_id": None,
        "match_confidence": None,
    }
    if minimized_payload.get("api_level") is not None:
        hardware_catalog["api_level"] = minimized_payload["api_level"]

    ecosystem = "android_apk" if minimized_payload["platform"] == "android" else "apple_mobile"
    software_entries: list[dict[str, Any]] = []
    for pkg in minimized_payload.get("packages", ()):
        entry: dict[str, Any] = {
            "ecosystem": ecosystem,
            "package_name": pkg["package_name"],
            "version_code": pkg["version_code"],
            "version_name": pkg["version_name"],
            "version_name_state": pkg["version_name_state"],
        }
        if pkg.get("app_label") is not None:
            entry["app_label"] = pkg["app_label"]
        software_entries.append(entry)

    software_catalog = {
        "collection": "software_catalog",
        "ecosystem": ecosystem,
        "packages": software_entries,
        "catalog_id": None,
        "match_confidence": None,
    }
    projection = {
        "hardware_catalog": hardware_catalog,
        "software_catalog": software_catalog,
    }
    leaks = catalog_projection_leaks(projection)
    if leaks:
        raise MobilePrivacyBoundaryError(
            "catalog_boundary_leak",
            f"user_data-only field(s) leaked into catalog projection: {leaks}",
        )
    return projection


def _resolve_android_visibility(ctx: MobileCollectionContext) -> tuple[bool, str, str]:
    assert ctx.api_level is not None and ctx.target_sdk is not None
    resolutions = capability_registry.resolve_all(
        api_level=ctx.api_level,
        target_sdk=ctx.target_sdk,
        permissions=ctx.granted_permissions,
        enrollment=ctx.enrollment_mode,
    )
    query_all_res = resolutions["package_visibility_query_all"]
    queries_res = resolutions["package_visibility_queries"]
    if ctx.api_level < capability_registry.VISIBILITY_FILTER_API:
        return False, "legacy-full", queries_res["evidence"]["reason_code"]
    if query_all_res["status"] == "available":
        return False, "enterprise-full", query_all_res["evidence"]["reason_code"]
    return True, "visibility-limited", query_all_res["evidence"]["reason_code"]


def minimize_mobile_payload(
    raw_snapshot: Mapping[str, Any],
    ctx: MobileCollectionContext,
    consent: ConsentScope | None,
) -> dict[str, Any]:
    """Minimize raw mobile snapshot before caching or upload, enforcing consent and policy."""
    if not isinstance(raw_snapshot, Mapping):
        raise MobilePrivacyContractError("invalid_snapshot", "raw_snapshot must be an object")
    if not isinstance(ctx, MobileCollectionContext):
        raise MobilePrivacyContractError("invalid_context", "ctx must be MobileCollectionContext")

    consent_ok, consent_err = evaluate_consent_for_time(
        consent,
        tenant_id=ctx.tenant_id,
        device_id=ctx.device_id,
        enrollment_uuid=ctx.enrollment_uuid,
        consent_id=ctx.consent_id,
        requested_scopes=ctx.requested_scopes,
        target_profile_scope=ctx.target_profile_scope,
        target_profile_id=ctx.target_profile_id,
        at_timestamp=ctx.observed_at,
    )
    if not consent_ok:
        return {
            "status": "denied",
            "reason_code": consent_err,
            "upload_allowed": False,
            "collection_performed": False,
            "minimized_payload": None,
            "envelope": None,
            "user_data_record": None,
            "hardware_catalog_projection": None,
            "software_catalog_projection": None,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
        }

    assert consent is not None
    raw_source_sha256 = sha256(canonical(dict(raw_snapshot)))

    dropped_restricted: set[str] = set()
    dropped_unknown: set[str] = set()
    dropped_personal_apps_count = 0
    dropped_out_of_scope_profiles_count = 0
    visibility_filtered_count = 0

    known_snapshot_containers = {
        "model_metadata",
        "build",
        "packages",
        "installed_applications",
        "identifiers",
        "device_identifiers",
        "raw_identifiers",
        "user_info",
        "self_package_name",
        "os_version",
        "api_level",
        "platform",
    }

    for key, val in raw_snapshot.items():
        key_str = str(key)
        norm_key = policy.normalize_identifier_key(key_str)
        if policy.is_restricted_identifier_key(key_str):
            dropped_restricted.add(key_str)
        elif norm_key in policy.PERSONAL_APP_COLLECTION_KEYS:
            if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
                dropped_personal_apps_count += len(val)
            elif val is not None:
                dropped_personal_apps_count += 1
        elif norm_key in policy.OUT_OF_SCOPE_PROFILE_COLLECTION_KEYS:
            if isinstance(val, Sequence) and not isinstance(val, (str, bytes)):
                dropped_out_of_scope_profiles_count += len(val)
            elif isinstance(val, Mapping):
                dropped_out_of_scope_profiles_count += len(val)
            elif val is not None:
                dropped_out_of_scope_profiles_count += 1
        elif key_str in ("identifiers", "device_identifiers", "raw_identifiers", "user_info"):
            if isinstance(val, Mapping):
                _scan_nested_dict_drops(
                    val,
                    dropped_restricted=dropped_restricted,
                    dropped_unknown=dropped_unknown,
                )
            elif val is not None:
                dropped_unknown.add(key_str)
        elif key_str not in known_snapshot_containers:
            dropped_unknown.add(key_str)

    # Filter model_metadata to catalog-safe product traits only.
    raw_model = raw_snapshot.get("model_metadata") or raw_snapshot.get("build") or {}
    if not isinstance(raw_model, Mapping):
        raise MobilePrivacyContractError("invalid_snapshot", "model_metadata must be an object")
    minimized_model: dict[str, Any] = {}
    if "device_posture" in ctx.requested_scopes:
        for key, val in raw_model.items():
            key_str = str(key)
            if policy.is_restricted_identifier_key(key_str):
                dropped_restricted.add(key_str)
            elif key_str in policy.ALLOWED_MODEL_METADATA_FIELDS and val is not None:
                if _has_masking_placeholder(val):
                    raise MobilePrivacyBoundaryError(
                        "masking_placeholder_in_upload_payload",
                        f"masking placeholder in model_metadata.{key_str}",
                    )
                minimized_model[key_str] = copy.deepcopy(val)
            elif key_str not in policy.ALLOWED_MODEL_METADATA_FIELDS:
                dropped_unknown.add(f"model_metadata.{key_str}")

    # Determine visibility mode.
    if ctx.platform == "android":
        if ctx.target_profile_scope == policy.PROFILE_SELF_APP_ONLY:
            visibility_limited = True
            visibility_mode = "self-app-only"
            visibility_reason = "unmanaged_app_scoped"
        else:
            visibility_limited, visibility_mode, visibility_reason = _resolve_android_visibility(ctx)
    else:
        if ctx.target_profile_scope == policy.PROFILE_SELF_APP_ONLY:
            visibility_limited = True
            visibility_mode = "self-app-only"
            visibility_reason = "app_sandbox_isolation"
        elif ctx.target_profile_scope == policy.PROFILE_MANAGED_BYOD:
            visibility_limited = True
            visibility_mode = "byod-managed-only"
            visibility_reason = "byod_managed_apps_only"
        else:
            visibility_limited = False
            visibility_mode = "supervised-managed"
            visibility_reason = "supervised_mdm_authorized"

    declared_pkgs = set(ctx.declared_queries_packages)
    declared_intents = set(ctx.declared_queries_intents)
    raw_packages = (
        raw_snapshot.get("packages")
        if raw_snapshot.get("packages") is not None
        else raw_snapshot.get("installed_applications", ())
    )
    if not isinstance(raw_packages, Sequence) or isinstance(raw_packages, (str, bytes)):
        raise MobilePrivacyContractError("invalid_snapshot", "packages must be a sequence")

    include_apps = bool(
        {"managed_app_inventory", "self_app_metadata"}.intersection(ctx.requested_scopes)
    )
    self_pkg_name = raw_snapshot.get("self_package_name")

    minimized_packages: list[dict[str, Any]] = []
    seen_pkg_names: set[str] = set()
    for raw_pkg in raw_packages:
        if not isinstance(raw_pkg, Mapping):
            raise MobilePrivacyContractError("invalid_package_record", "package must be an object")

        # Always audit restricted/unknown keys inside raw package entries even if dropped.
        for key in raw_pkg:
            key_str = str(key)
            if policy.is_restricted_identifier_key(key_str):
                dropped_restricted.add(key_str)

        if _is_personal_app_entry(raw_pkg, ctx.target_profile_scope):
            dropped_personal_apps_count += 1
            continue

        pkg_scope = raw_pkg.get("profile_scope")
        pkg_id = raw_pkg.get("profile_id")
        if pkg_scope != ctx.target_profile_scope or pkg_id != ctx.target_profile_id:
            dropped_out_of_scope_profiles_count += 1
            continue

        pkg_name = raw_pkg.get("package_name")
        if not isinstance(pkg_name, str) or not _PACKAGE_RE.fullmatch(pkg_name):
            raise MobilePrivacyContractError(
                "invalid_package_name",
                f"invalid package_name {pkg_name!r}",
            )

        if ctx.target_profile_scope == policy.PROFILE_SELF_APP_ONLY:
            is_self = bool(raw_pkg.get("is_self_app", False)) or (
                self_pkg_name is not None and pkg_name == self_pkg_name
            )
            if not is_self:
                visibility_filtered_count += 1
                continue

        if ctx.platform == "android" and visibility_limited and ctx.target_profile_scope == policy.PROFILE_WORK:
            pkg_intents = set(raw_pkg.get("matches_intents", ()))
            exempt = bool(raw_pkg.get("visibility_exempt", False))
            if (
                pkg_name not in declared_pkgs
                and not declared_intents.intersection(pkg_intents)
                and not exempt
            ):
                visibility_filtered_count += 1
                continue

        if not include_apps:
            continue

        if pkg_name in seen_pkg_names:
            raise MobilePrivacyContractError(
                "duplicate_package_in_same_profile",
                f"duplicate package_name {pkg_name!r} in target profile",
            )
        seen_pkg_names.add(pkg_name)

        version_code = raw_pkg.get("version_code")
        if isinstance(version_code, bool) or not isinstance(version_code, int) or version_code < 1:
            raise MobilePrivacyContractError(
                "invalid_version_code",
                f"version_code must be integer >= 1, got {version_code!r}",
            )
        version_name = raw_pkg.get("version_name")
        if version_name is not None and (not isinstance(version_name, str) or not version_name.strip()):
            raise MobilePrivacyContractError(
                "invalid_version_name",
                f"version_name must be null or non-empty string, got {version_name!r}",
            )
        app_label = raw_pkg.get("app_label")
        if _has_masking_placeholder(version_name) or _has_masking_placeholder(app_label):
            raise MobilePrivacyBoundaryError(
                "masking_placeholder_in_upload_payload",
                f"masking placeholder in package {pkg_name!r}",
            )

        known_pkg_meta = {
            "ownership",
            "is_personal",
            "management_scope",
            "managed",
            "matches_intents",
            "visibility_exempt",
            "is_self_app",
        }
        for key in raw_pkg:
            key_str = str(key)
            if (
                key_str not in policy.ALLOWED_PACKAGE_FIELDS
                and key_str not in known_pkg_meta
                and not policy.is_restricted_identifier_key(key_str)
            ):
                dropped_unknown.add(f"package.{key_str}")

        pkg_entry: dict[str, Any] = {
            "package_name": pkg_name,
            "version_code": version_code,
            "version_name": version_name,
            "version_name_state": "observed" if version_name is not None else "unknown",
            "profile_scope": ctx.target_profile_scope,
            "profile_id": ctx.target_profile_id,
            "is_managed": bool(
                raw_pkg.get(
                    "is_managed",
                    ctx.target_profile_scope != policy.PROFILE_SELF_APP_ONLY,
                )
            ),
            "visibility_basis": visibility_mode,
        }
        if app_label is not None:
            pkg_entry["app_label"] = app_label
        minimized_packages.append(pkg_entry)

    minimized_packages.sort(key=lambda p: p["package_name"])

    unverified_fields = [
        "catalog_match",
        "cross_profile_visibility",
        "hardware_revision",
        "personal_apps_inventory",
        "restricted_hardware_identifiers",
    ]
    if any(pkg["version_name"] is None for pkg in minimized_packages):
        unverified_fields.append("package_version_name")
    if "os_build" not in minimized_model:
        unverified_fields.append("os_build")
    unverified_fields = sorted(set(unverified_fields))

    visibility_summary = {
        "visibility_mode": visibility_mode,
        "visibility_limited": visibility_limited,
        "cross_profile_visibility": "unknown",
        "invisible_apps_state": "unknown",
        "absent_package_implies_uninstall": False,
        "all_app_enumeration_assumed": False,
        "personal_apps_visibility": "not_collected_out_of_policy",
        "dropped_restricted_identifiers_count": len(dropped_restricted),
        "dropped_personal_apps_count": dropped_personal_apps_count,
        "dropped_out_of_scope_profiles_count": dropped_out_of_scope_profiles_count,
        "dropped_unknown_fields_count": len(dropped_unknown),
        "visibility_filtered_count": visibility_filtered_count,
    }

    payload_core: dict[str, Any] = {
        "schema_version": ctx.schema_version,
        "collector_version": ctx.collector_version,
        "platform": ctx.platform,
        "os_version": ctx.os_version,
        "enrollment_mode": ctx.enrollment_mode,
        "tenant_id": ctx.tenant_id,
        "device_id": ctx.device_id,
        "enrollment_uuid": ctx.enrollment_uuid,
        "source_id": ctx.source_id,
        "consent_id": ctx.consent_id,
        "consent_scope": sorted(ctx.requested_scopes),
        "profile_scope": ctx.target_profile_scope,
        "profile_id": ctx.target_profile_id,
        "observed_at": ctx.observed_at,
        "ingested_at": ctx.ingested_at,
        "model_metadata": minimized_model,
        "visibility_summary": visibility_summary,
        "packages": minimized_packages,
        "unverified_fields": unverified_fields,
        "raw_source_sha256": raw_source_sha256,
    }
    if ctx.api_level is not None:
        payload_core["api_level"] = ctx.api_level

    minimized_payload_sha256 = sha256(canonical(payload_core))
    minimized_payload = {
        **payload_core,
        "minimized_payload_sha256": minimized_payload_sha256,
    }

    # Hard upload boundary verification before returning.
    validate_upload_payload_boundary(minimized_payload)

    obs_id = _deterministic_uuid(
        "uad:e11-wp21:obs",
        ctx.tenant_id,
        ctx.device_id,
        ctx.enrollment_uuid,
        str(ctx.target_profile_scope),
        str(ctx.target_profile_id),
        minimized_payload_sha256,
    )
    source_record_id = (
        f"mobile-privacy-gate:{ctx.platform}:{ctx.target_profile_scope}:"
        f"{ctx.target_profile_id}:{_short_digest(minimized_payload_sha256)}"
    )

    quality_reasons: list[str] = []
    if visibility_limited:
        quality_reasons.append(f"visibility_{visibility_mode}")
    if any(pkg["version_name"] is None for pkg in minimized_packages):
        quality_reasons.append("version_name_unknown")
    quality_state = "partial" if (quality_reasons or not minimized_packages) else "observed"

    envelope_raw_value = {
        "platform": ctx.platform,
        "os_version": ctx.os_version,
        "profile_scope": ctx.target_profile_scope,
        "profile_id": ctx.target_profile_id,
        "model_metadata": minimized_model,
        "packages": minimized_packages,
        "minimized_pre_upload": True,
    }
    if ctx.api_level is not None:
        envelope_raw_value["api_level"] = ctx.api_level

    envelope = {
        "source_id": ctx.source_id,
        "source_record_id": source_record_id,
        "device_id": ctx.device_id,
        "observation_id": obs_id,
        "observed_at": ctx.observed_at,
        "ingested_at": ctx.ingested_at,
        "collector_version": ctx.collector_version,
        "schema_version": ctx.schema_version,
        "raw_value": envelope_raw_value,
        "normalized_value": {
            "platform": ctx.platform,
            "os_version": ctx.os_version,
            "enrollment_mode": ctx.enrollment_mode,
            "profile_scope": ctx.target_profile_scope,
            "profile_id": ctx.target_profile_id,
            "consent_id": ctx.consent_id,
            "consent_scope": sorted(ctx.requested_scopes),
            "model_metadata": minimized_model,
            "visibility_summary": visibility_summary,
            "packages": minimized_packages,
            "unverified_fields": unverified_fields,
            "provenance": {
                "raw_source_sha256": raw_source_sha256,
                "minimized_payload_sha256": minimized_payload_sha256,
                "lineage": [raw_source_sha256, minimized_payload_sha256],
                "origin": {
                    "kind": "device_local",
                    "tenant_id": ctx.tenant_id,
                    "device_id": ctx.device_id,
                    "collector": policy.SOURCE_NAME,
                    "locator": f"mobile/{ctx.platform}/{ctx.target_profile_scope}-{ctx.target_profile_id}",
                },
            },
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": quality_reasons,
        },
    }

    projections = catalog_projection(minimized_payload)
    user_data_record = {
        "collection": "user_data",
        "source": policy.SOURCE_NAME,
        "tenant_id": ctx.tenant_id,
        "device_id": ctx.device_id,
        "enrollment_uuid": ctx.enrollment_uuid,
        "consent_id": ctx.consent_id,
        "consent_scope": sorted(ctx.requested_scopes),
        "profile_scope": ctx.target_profile_scope,
        "profile_id": ctx.target_profile_id,
        "observation_id": obs_id,
        "source_record_id": source_record_id,
        "storage_stage": "pre_upload_minimized",
        "post_upload_masking_used": False,
        "minimized_payload": minimized_payload,
        "envelope": envelope,
        "unverified_fields": unverified_fields,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "zero_device_control_commands": True,
    }

    return {
        "status": "minimized",
        "reason_code": visibility_reason,
        "upload_allowed": True,
        "collection_performed": True,
        "storage_stage": "pre_upload_minimized",
        "post_upload_masking_used": False,
        "pinned_platform": copy.deepcopy(policy.PINNED_PLATFORMS[ctx.platform]),
        "policy_audit": {
            "dropped_restricted_identifiers": sorted(dropped_restricted),
            "dropped_personal_apps_count": dropped_personal_apps_count,
            "dropped_out_of_scope_profiles_count": dropped_out_of_scope_profiles_count,
            "dropped_unknown_fields": sorted(dropped_unknown),
            "visibility_filtered_count": visibility_filtered_count,
        },
        "minimized_payload": minimized_payload,
        "envelope": envelope,
        "user_data_record": user_data_record,
        "hardware_catalog_projection": projections["hardware_catalog"],
        "software_catalog_projection": projections["software_catalog"],
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
        "zero_device_control_commands": True,
    }


class MobileCachedUploadStore:
    """Offline local upload cache, consent gate, and erase-handoff store."""

    def __init__(self) -> None:
        self._consents: dict[tuple[str, str, str], ConsentScope] = {}
        self._cached_uploads: list[dict[str, Any]] = []
        self._uploaded_user_data: list[dict[str, Any]] = []
        self._erase_handoffs: dict[str, dict[str, Any]] = {}
        self._tombstones: list[dict[str, Any]] = []
        self._audit_log: list[dict[str, Any]] = []

    @property
    def audit_log(self) -> tuple[dict[str, Any], ...]:
        return tuple(copy.deepcopy(self._audit_log))

    @property
    def tombstones(self) -> tuple[dict[str, Any], ...]:
        return tuple(copy.deepcopy(self._tombstones))

    def register_consent(self, consent: ConsentScope) -> ConsentScope:
        if not isinstance(consent, ConsentScope):
            raise MobilePrivacyContractError("invalid_consent", "consent must be ConsentScope")
        key = (consent.tenant_id, consent.device_id, consent.consent_id)
        self._consents[key] = consent
        self._audit_log.append(
            {
                "event": "consent_registered",
                "tenant_id": consent.tenant_id,
                "device_id": consent.device_id,
                "consent_id": consent.consent_id,
                "status": consent.status,
                "allowed_scopes": list(consent.allowed_scopes),
            }
        )
        return consent

    def get_consent(
        self, *, tenant_id: str, device_id: str, consent_id: str
    ) -> ConsentScope | None:
        return self._consents.get((tenant_id, device_id, consent_id))

    def cached_uploads(self, *, tenant_id: str, device_id: str | None = None) -> list[dict[str, Any]]:
        return [
            copy.deepcopy(entry)
            for entry in self._cached_uploads
            if entry["tenant_id"] == tenant_id
            and (device_id is None or entry["device_id"] == device_id)
        ]

    def uploaded_user_data(
        self, *, tenant_id: str, device_id: str | None = None
    ) -> list[dict[str, Any]]:
        return [
            copy.deepcopy(rec)
            for rec in self._uploaded_user_data
            if rec["tenant_id"] == tenant_id
            and (device_id is None or rec["device_id"] == device_id)
        ]

    def get_erase_handoff(self, *, tenant_id: str, handoff_id: str) -> dict[str, Any] | None:
        rec = self._erase_handoffs.get(handoff_id)
        if rec is None or rec["tenant_id"] != tenant_id:
            return None
        return copy.deepcopy(rec)

    def stage_for_upload(
        self,
        raw_snapshot: Mapping[str, Any],
        ctx: MobileCollectionContext,
    ) -> dict[str, Any]:
        """Minimize payload and stage into local upload cache if consent is valid."""
        consent = self.get_consent(
            tenant_id=ctx.tenant_id,
            device_id=ctx.device_id,
            consent_id=ctx.consent_id,
        )
        res = minimize_mobile_payload(raw_snapshot, ctx, consent)
        if not res["upload_allowed"]:
            self._audit_log.append(
                {
                    "event": "stage_blocked",
                    "tenant_id": ctx.tenant_id,
                    "device_id": ctx.device_id,
                    "consent_id": ctx.consent_id,
                    "reason_code": res["reason_code"],
                }
            )
            return {**res, "staged": False, "cache_entry_id": None}

        payload = res["minimized_payload"]
        cache_entry_id = _deterministic_uuid(
            "uad:e11-wp21:cache",
            ctx.tenant_id,
            ctx.device_id,
            ctx.consent_id,
            payload["minimized_payload_sha256"],
            ctx.observed_at,
        )
        cache_entry = {
            "cache_entry_id": cache_entry_id,
            "tenant_id": ctx.tenant_id,
            "device_id": ctx.device_id,
            "enrollment_uuid": ctx.enrollment_uuid,
            "consent_id": ctx.consent_id,
            "consent_scope": list(ctx.requested_scopes),
            "profile_scope": ctx.target_profile_scope,
            "profile_id": ctx.target_profile_id,
            "observation_id": res["user_data_record"]["observation_id"],
            "source_record_id": res["user_data_record"]["source_record_id"],
            "staged_at": ctx.ingested_at,
            "minimized_payload": payload,
            "user_data_record": res["user_data_record"],
            "hardware_catalog_projection": res["hardware_catalog_projection"],
            "software_catalog_projection": res["software_catalog_projection"],
        }
        self._cached_uploads.append(cache_entry)
        self._audit_log.append(
            {
                "event": "payload_staged_for_upload",
                "tenant_id": ctx.tenant_id,
                "device_id": ctx.device_id,
                "consent_id": ctx.consent_id,
                "cache_entry_id": cache_entry_id,
            }
        )
        return {**res, "staged": True, "cache_entry_id": cache_entry_id}

    def _emit_erase_handoff(
        self,
        *,
        tenant_id: str,
        device_id: str,
        enrollment_uuid: str,
        consent_id: str,
        trigger: str,
        requested_at: str,
        purged_cached: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if trigger not in policy.ERASE_HANDOFF_TRIGGERS:
            raise MobilePrivacyContractError(
                "invalid_erase_trigger",
                f"erase handoff trigger {trigger!r} is unsupported",
            )
        parse_utc_timestamp(requested_at, field_name="requested_at")

        purged_cache_ids = [entry["cache_entry_id"] for entry in purged_cached]
        remote_obs_ids = sorted(
            {
                rec["observation_id"]
                for rec in self._uploaded_user_data
                if rec["tenant_id"] == tenant_id
                and rec["device_id"] == device_id
                and rec["enrollment_uuid"] == enrollment_uuid
            }
        )
        remote_source_ids = sorted(
            {
                rec["source_record_id"]
                for rec in self._uploaded_user_data
                if rec["tenant_id"] == tenant_id
                and rec["device_id"] == device_id
                and rec["enrollment_uuid"] == enrollment_uuid
            }
        )
        handoff_id = _deterministic_uuid(
            "uad:e11-wp21:erase",
            tenant_id,
            device_id,
            enrollment_uuid,
            consent_id,
            trigger,
            requested_at,
        )
        tombstone_id = _deterministic_uuid(
            "uad:e11-wp21:tombstone",
            handoff_id,
            tenant_id,
            device_id,
        )
        tombstone = {
            "tombstone_id": tombstone_id,
            "handoff_id": handoff_id,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "enrollment_uuid": enrollment_uuid,
            "consent_id": consent_id,
            "erased_scope": "mobile_user_data_and_upload_cache",
            "erased_at": requested_at,
            "contains_payload_values": False,
        }
        self._tombstones.append(tombstone)

        handoff = {
            "handoff_id": handoff_id,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "enrollment_uuid": enrollment_uuid,
            "consent_id": consent_id,
            "trigger": trigger,
            "requested_at": requested_at,
            "acknowledged_at": None,
            "handoff_state": policy.ERASE_STATE_PENDING_ACK,
            "local_cache_purged": True,
            "purged_cached_count": len(purged_cache_ids),
            "purged_cached_record_ids": purged_cache_ids,
            "remote_delete_targets": {
                "collection": "user_data",
                "tenant_id": tenant_id,
                "device_id": device_id,
                "enrollment_uuid": enrollment_uuid,
                "observation_ids": remote_obs_ids,
                "source_record_ids": remote_source_ids,
            },
            "shared_catalog_impact": "none_personal_data_excluded",
            "audit_tombstone": tombstone,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
        }
        self._erase_handoffs[handoff_id] = handoff
        self._audit_log.append(
            {
                "event": "erase_handoff_emitted",
                "handoff_id": handoff_id,
                "tenant_id": tenant_id,
                "device_id": device_id,
                "consent_id": consent_id,
                "trigger": trigger,
                "purged_cached_count": len(purged_cache_ids),
            }
        )
        return copy.deepcopy(handoff)

    def revoke_consent(
        self,
        *,
        tenant_id: str,
        device_id: str,
        consent_id: str,
        revoked_at: str,
        reason: str,
        purge_cached_immediately: bool = True,
    ) -> dict[str, Any]:
        """Revoke consent, optionally deferring cache purge until upload flush check."""
        _require_uuid(tenant_id, "tenant_id")
        _require_uuid(device_id, "device_id")
        _require_uuid(consent_id, "consent_id")
        parse_utc_timestamp(revoked_at, field_name="revoked_at")
        _require_non_empty_str(reason, "reason", code="invalid_revocation_reason")

        key = (tenant_id, device_id, consent_id)
        existing = self._consents.get(key)
        if existing is None:
            raise MobilePrivacyContractError(
                "consent_not_found",
                f"no consent {consent_id} registered for tenant/device",
            )
        revoked_consent = ConsentScope(
            consent_id=existing.consent_id,
            tenant_id=existing.tenant_id,
            device_id=existing.device_id,
            enrollment_uuid=existing.enrollment_uuid,
            purpose=existing.purpose,
            allowed_scopes=existing.allowed_scopes,
            allowed_profile_scopes=existing.allowed_profile_scopes,
            allowed_profile_ids=existing.allowed_profile_ids,
            granted_at=existing.granted_at,
            status=policy.CONSENT_STATUS_REVOKED,
            expires_at=existing.expires_at,
            revoked_at=revoked_at,
            revocation_reason=reason,
            allow_personal_apps=False,
            compute_opt_in_granted=False,
        )
        self._consents[key] = revoked_consent

        handoff: dict[str, Any] | None = None
        purged_count = 0
        if purge_cached_immediately:
            kept: list[dict[str, Any]] = []
            purged: list[dict[str, Any]] = []
            for entry in self._cached_uploads:
                if (
                    entry["tenant_id"] == tenant_id
                    and entry["device_id"] == device_id
                    and entry["consent_id"] == consent_id
                ):
                    purged.append(entry)
                else:
                    kept.append(entry)
            self._cached_uploads = kept
            purged_count = len(purged)
            handoff = self._emit_erase_handoff(
                tenant_id=tenant_id,
                device_id=device_id,
                enrollment_uuid=existing.enrollment_uuid,
                consent_id=consent_id,
                trigger="consent_revoked",
                requested_at=revoked_at,
                purged_cached=purged,
            )

        self._audit_log.append(
            {
                "event": "consent_revoked",
                "tenant_id": tenant_id,
                "device_id": device_id,
                "consent_id": consent_id,
                "revoked_at": revoked_at,
                "purged_cached_count": purged_count,
            }
        )
        return {
            "status": "revoked",
            "consent_id": consent_id,
            "revoked_at": revoked_at,
            "revocation_reason": reason,
            "purged_cached_count": purged_count,
            "erase_handoff": handoff,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
        }

    def flush_cached_uploads(
        self,
        *,
        tenant_id: str,
        device_id: str,
        upload_at: str,
    ) -> dict[str, Any]:
        """Re-check consent & upload boundary for cached items before uploading."""
        _require_uuid(tenant_id, "tenant_id")
        _require_uuid(device_id, "device_id")
        parse_utc_timestamp(upload_at, field_name="upload_at")

        uploaded_records: list[dict[str, Any]] = []
        blocked_entries: list[dict[str, Any]] = []
        blocked_reasons: list[str] = []
        remaining_cache: list[dict[str, Any]] = []

        for entry in self._cached_uploads:
            if entry["tenant_id"] != tenant_id or entry["device_id"] != device_id:
                remaining_cache.append(entry)
                continue

            consent = self.get_consent(
                tenant_id=tenant_id,
                device_id=device_id,
                consent_id=entry["consent_id"],
            )
            consent_ok, reason = evaluate_consent_for_time(
                consent,
                tenant_id=entry["tenant_id"],
                device_id=entry["device_id"],
                enrollment_uuid=entry["enrollment_uuid"],
                consent_id=entry["consent_id"],
                requested_scopes=entry["consent_scope"],
                target_profile_scope=entry["profile_scope"],
                target_profile_id=entry["profile_id"],
                at_timestamp=upload_at,
            )
            if not consent_ok:
                blocked_entries.append(entry)
                blocked_reasons.append(reason or "consent_revoked")
                continue

            # Re-verify hard upload boundary gate immediately ahead of transmission.
            validate_upload_payload_boundary(entry["minimized_payload"])
            self._uploaded_user_data.append(copy.deepcopy(entry["user_data_record"]))
            uploaded_records.append(copy.deepcopy(entry["user_data_record"]))

        self._cached_uploads = remaining_cache

        erase_handoffs: list[dict[str, Any]] = []
        if blocked_entries:
            grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for entry in blocked_entries:
                grouped.setdefault(
                    (entry["enrollment_uuid"], entry["consent_id"]), []
                ).append(entry)
            for (enrollment_uuid, consent_id), purged_group in grouped.items():
                trigger = (
                    "cached_upload_blocked_on_expiry"
                    if "consent_expired" in blocked_reasons
                    else "cached_upload_blocked_on_revocation"
                )
                erase_handoffs.append(
                    self._emit_erase_handoff(
                        tenant_id=tenant_id,
                        device_id=device_id,
                        enrollment_uuid=enrollment_uuid,
                        consent_id=consent_id,
                        trigger=trigger,
                        requested_at=upload_at,
                        purged_cached=purged_group,
                    )
                )

        if blocked_entries and not uploaded_records:
            status = (
                "blocked_consent_expired"
                if "consent_expired" in blocked_reasons
                else "blocked_consent_revoked"
            )
            reason_code = (
                "consent_expired_ahead_of_upload"
                if "consent_expired" in blocked_reasons
                else "consent_revoked_ahead_of_upload"
            )
        elif blocked_entries and uploaded_records:
            status = "partial_blocked"
            reason_code = "partial_consent_block_ahead_of_upload"
        else:
            status = "uploaded"
            reason_code = "consent_verified_pre_upload"

        return {
            "status": status,
            "reason_code": reason_code,
            "upload_allowed": len(uploaded_records) > 0 and not blocked_entries,
            "uploaded_count": len(uploaded_records),
            "uploaded_records": uploaded_records,
            "purged_cached_count": len(blocked_entries),
            "remaining_cached_count": len(
                [
                    e
                    for e in self._cached_uploads
                    if e["tenant_id"] == tenant_id and e["device_id"] == device_id
                ]
            ),
            "erase_handoffs": erase_handoffs,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
            "zero_device_control_commands": True,
        }

    def request_erase_handoff(
        self,
        *,
        tenant_id: str,
        device_id: str,
        enrollment_uuid: str,
        consent_id: str,
        requested_at: str,
        trigger: str = "user_erasure_request",
    ) -> dict[str, Any]:
        """Purge local cache for device/enrollment and emit explicit erase handoff."""
        _require_uuid(tenant_id, "tenant_id")
        _require_uuid(device_id, "device_id")
        _require_uuid(enrollment_uuid, "enrollment_uuid")
        _require_uuid(consent_id, "consent_id")

        kept: list[dict[str, Any]] = []
        purged: list[dict[str, Any]] = []
        for entry in self._cached_uploads:
            if (
                entry["tenant_id"] == tenant_id
                and entry["device_id"] == device_id
                and entry["enrollment_uuid"] == enrollment_uuid
            ):
                purged.append(entry)
            else:
                kept.append(entry)
        self._cached_uploads = kept

        return self._emit_erase_handoff(
            tenant_id=tenant_id,
            device_id=device_id,
            enrollment_uuid=enrollment_uuid,
            consent_id=consent_id,
            trigger=trigger,
            requested_at=requested_at,
            purged_cached=purged,
        )

    def acknowledge_erase_handoff(
        self,
        *,
        tenant_id: str,
        handoff_id: str,
        acknowledged_at: str,
    ) -> dict[str, Any]:
        """Confirm backend user_data deletion for an explicit erase handoff."""
        _require_uuid(tenant_id, "tenant_id")
        _require_uuid(handoff_id, "handoff_id")
        ack_dt = parse_utc_timestamp(acknowledged_at, field_name="acknowledged_at")

        handoff = self._erase_handoffs.get(handoff_id)
        if handoff is None or handoff["tenant_id"] != tenant_id:
            raise MobilePrivacyBoundaryError(
                "erase_handoff_not_found",
                f"erase handoff {handoff_id} not found for tenant",
            )
        req_dt = parse_utc_timestamp(handoff["requested_at"], field_name="requested_at")
        if ack_dt < req_dt:
            raise MobilePrivacyContractError(
                "invalid_timestamp_order",
                "acknowledged_at cannot precede requested_at",
            )

        # Delete targeted user_data rows in the store to complete the handoff.
        target = handoff["remote_delete_targets"]
        self._uploaded_user_data = [
            rec
            for rec in self._uploaded_user_data
            if not (
                rec["tenant_id"] == tenant_id
                and rec["device_id"] == target["device_id"]
                and rec["enrollment_uuid"] == target["enrollment_uuid"]
            )
        ]
        handoff["handoff_state"] = policy.ERASE_STATE_ACKNOWLEDGED
        handoff["acknowledged_at"] = acknowledged_at
        self._audit_log.append(
            {
                "event": "erase_handoff_acknowledged",
                "handoff_id": handoff_id,
                "tenant_id": tenant_id,
                "acknowledged_at": acknowledged_at,
            }
        )
        return copy.deepcopy(handoff)


def load_fixture(path: Path | str) -> dict[str, Any]:
    """Load and structurally validate the synthetic mobile privacy fixture bundle."""
    fixture_path = Path(path)
    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise MobilePrivacyContractError("invalid_fixture", "fixture root must be an object")
    missing = sorted(FIXTURE_REQUIRED_FIELDS - set(data))
    if missing:
        raise MobilePrivacyContractError(
            "invalid_fixture", f"fixture missing required fields: {missing}"
        )
    if data.get("synthetic") is not True:
        raise MobilePrivacyContractError("invalid_fixture", "fixture must set synthetic: true")
    if data.get("contains_real_pii_or_serials") is not False:
        raise MobilePrivacyContractError(
            "invalid_fixture", "fixture must set contains_real_pii_or_serials: false"
        )
    seen_ids: set[str] = set()
    for case in data["cases"]:
        if not isinstance(case, Mapping):
            raise MobilePrivacyContractError("invalid_fixture", "each case must be an object")
        c_missing = sorted(CASE_REQUIRED_FIELDS - set(case))
        if c_missing:
            raise MobilePrivacyContractError(
                "invalid_fixture", f"case missing required fields: {c_missing}"
            )
        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid) or cid in seen_ids:
            raise MobilePrivacyContractError("invalid_fixture", f"invalid/duplicate case id {cid!r}")
        seen_ids.add(cid)
    return dict(data)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture's synthetic replay cases as a Markdown table."""
    lines = [
        "| case | kind | tags | summary |",
        "| --- | --- | --- | --- |",
    ]
    for case in fixture["cases"]:
        tags = ", ".join(case["tags"])
        lines.append(
            f"| `{case['id']}` | `{case['kind']}` | `{tags}` | {case['summary']} |"
        )
    return "\n".join(lines)
