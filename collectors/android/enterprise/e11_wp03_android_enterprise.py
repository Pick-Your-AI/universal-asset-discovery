"""Import approved Android Enterprise enrollment records in read-only mode.

Stdlib only (Python 3.12+). This adapter is 100% offline: it consumes recorded
synthetic JSON responses from approved Android Enterprise read-only operations
(``enterprises.devices.list``, ``enterprises.devices.get``,
``enterprises.policies.get``) and emits source-scoped ``user_data`` records.

Invariants enforced by this module:
- Unavailable, empty, insufficient, or write-capable admin scopes fail closed.
- Write and device-control operations are refused before inspecting payload data.
- Personal apps and personal-profile entries are never imported or named.
- Unit identifiers (serials, IMEIs, MEIDs, MACs, enterprise resource names,
  tenant/enterprise/device/user IDs) remain inside ``user_data`` and are
  rejected by ``catalog_projection``.
- Source payload lineage (``source_record_id``, ``source_payload_sha256``) and
  explicit ``unverified_fields`` are preserved; nothing is ever fabricated.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any


def _load_policy_module() -> Any:
    name = "e11_wp03_android_enterprise_policy"
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    policy_path = Path(__file__).with_name(f"{name}.py")
    spec = importlib.util.spec_from_file_location(name, policy_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load sibling policy module from {policy_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_policy_module()

SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "0.1.0"
SOURCE = "android_enterprise"

STATUS_COMPLETE = "complete"
STATUS_PARTIAL = "partial"
STATUS_RETIRED = "retired"
STATUS_DENIED = "denied"
STATUS_UNSUPPORTED = "unsupported"
STATUS_MALFORMED = "malformed"
STATUSES = frozenset(
    {
        STATUS_COMPLETE,
        STATUS_PARTIAL,
        STATUS_RETIRED,
        STATUS_DENIED,
        STATUS_UNSUPPORTED,
        STATUS_MALFORMED,
    }
)

REASON_WRITE_OR_CONTROL = "write_or_device_control_refused"
REASON_UNSUPPORTED_ENROLLMENT = "unsupported_enrollment_mode"
REASON_INSUFFICIENT_SCOPE = "insufficient_admin_scope"
REASON_WRITE_SCOPE_DISALLOWED = "write_scope_not_allowed_in_readonly_mode"
REASON_API_ERROR = "api_error_response"
REASON_RETIRED = "enrollment_retired"
REASON_RETIRED_PRESENT = "retired_enrollments_present"
REASON_RESPONSE_NOT_OBJECT = "response_not_an_object"
REASON_MISSING_DEVICES = "missing_devices_list"
REASON_DEVICE_NOT_OBJECT = "device_item_not_an_object"
REASON_DEVICE_LIMIT = "device_limit"
REASON_MISSING_POLICY = "missing_policy_payload"
REASON_INVALID_APPS = "invalid_application_reports"
REASON_APP_ITEM = "application_item_not_an_object"
REASON_APP_LIMIT = "application_limit"
REASON_HARDWARE_WITHHELD = "hardware_identifiers_withheld"
REASON_UNEXPECTED_HARDWARE = "unexpected_hardware_identifiers"
REASON_ENROLLMENT_MISMATCH = "enrollment_mode_mismatch"
REASON_PAGE_TOKEN_REDACTED = "page_token_redacted"
REASON_PERSONAL_APPS_EXCLUDED = "personal_applications_excluded"

REQUIRED_TAGS = frozenset(
    {
        "allowed",
        "work-profile-byod",
        "personal-apps-excluded",
        "redacted-pagination",
        "retired-enrollment",
        "insufficient-scope",
        "unsupported",
    }
)
TAGS = frozenset(
    {
        "allowed",
        "fully-managed",
        "work-profile-byod",
        "cope",
        "dedicated-device",
        "personal-apps-excluded",
        "redacted-pagination",
        "retired-enrollment",
        "insufficient-scope",
        "unsupported",
        "malformed",
        "partial",
        "redacted",
        "unverified-fields",
    }
)

CASE_FIELDS = frozenset({"id", "operation", "scope", "response", "expected", "tags"})
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset(
    {
        "status",
        "partial_reasons",
        "managed_device_refs",
        "policy_capabilities",
        "managed_applications",
        "excluded_personal_apps_count",
        "excluded_unverified_apps_count",
        "unverified_fields",
        "redacted_fields",
        "user_data_fields",
    }
)
FIXTURE_FIELDS = frozenset(
    {"synthetic", "description", "android_enterprise", "base_scope", "cases"}
)
META_FIELDS = frozenset(
    {
        "documentation_root",
        "read_at",
        "pinned_platform",
        "project_platform",
        "platform_matrix_status",
    }
)

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_CASE_ID = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_SAFE_TOKEN_PREFIXES = ("REDACTED:", "EXAMPLE-")
_CORE_POLICY_CAPABILITY_KEYS = (
    "cameraDisabled",
    "screenCaptureDisabled",
    "encryptionPolicy",
    "playStoreMode",
)


class EnterpriseContractError(ValueError):
    """Raised when a scope, response, or fixture violates the contract."""


@dataclass(frozen=True)
class EnterprisePagination:
    """Opaque or redacted Android Enterprise list-pagination descriptor."""

    page_index: int
    page_size: int
    total: int | None = None
    next_token: str | None = None
    token_redacted: bool = False

    def __post_init__(self) -> None:
        if (
            isinstance(self.page_index, bool)
            or not isinstance(self.page_index, int)
            or self.page_index < 0
        ):
            raise EnterpriseContractError("pagination.page_index must be an integer >= 0")
        if (
            isinstance(self.page_size, bool)
            or not isinstance(self.page_size, int)
            or not 1 <= self.page_size <= policy.MAX_DEVICES_PER_PAGE
        ):
            raise EnterpriseContractError(
                f"pagination.page_size must be an integer in 1..{policy.MAX_DEVICES_PER_PAGE}"
            )
        if self.total is not None and (
            isinstance(self.total, bool)
            or not isinstance(self.total, int)
            or self.total < 0
        ):
            raise EnterpriseContractError("pagination.total must be null or an integer >= 0")
        if self.next_token is not None and (
            not isinstance(self.next_token, str) or not 0 < len(self.next_token) <= 256
        ):
            raise EnterpriseContractError(
                "pagination.next_token must be null or a string of 1..256 chars"
            )
        if not isinstance(self.token_redacted, bool):
            raise EnterpriseContractError("pagination.token_redacted must be a boolean")

    def to_dict(self) -> dict[str, Any]:
        return {
            "page_index": self.page_index,
            "page_size": self.page_size,
            "total": self.total,
            "next_token": self.next_token,
            "token_redacted": self.token_redacted,
        }


@dataclass(frozen=True)
class EnterpriseQueryScope:
    """Who/where/when and admin scope context of one read-only import query."""

    tenant_id: str
    enterprise_id: str
    device_id: str
    enrollment_mode: str
    operation: str
    granted_scopes: tuple[str, ...]
    queried_at: str
    redact_page_tokens: bool = True
    pagination: EnterprisePagination | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not _UUID.fullmatch(self.tenant_id):
            raise EnterpriseContractError("tenant_id must be a lowercase UUID")
        if (
            not isinstance(self.enterprise_id, str)
            or not 1 <= len(self.enterprise_id.strip()) <= 128
        ):
            raise EnterpriseContractError(
                "enterprise_id must be a non-empty string up to 128 chars"
            )
        if not isinstance(self.device_id, str) or not _UUID.fullmatch(self.device_id):
            raise EnterpriseContractError("device_id must be a lowercase UUID")
        if self.enrollment_mode not in {
            *policy.ENROLLMENT_MODES,
            policy.UNKNOWN_ENROLLMENT,
        }:
            raise EnterpriseContractError(
                f"unsupported enrollment_mode {self.enrollment_mode!r}"
            )
        if not isinstance(self.operation, str) or not self.operation:
            raise EnterpriseContractError("operation must be a non-empty string")
        if isinstance(self.granted_scopes, str) or not isinstance(
            self.granted_scopes, Sequence
        ):
            raise EnterpriseContractError("granted_scopes must be a sequence of strings")
        cleaned_scopes = []
        for item in self.granted_scopes:
            if not isinstance(item, str):
                raise EnterpriseContractError("granted_scopes entries must be strings")
            cleaned_scopes.append(item)
        object.__setattr__(self, "granted_scopes", tuple(cleaned_scopes))
        if not isinstance(self.queried_at, str) or not _TIMESTAMP.fullmatch(
            self.queried_at
        ):
            raise EnterpriseContractError(
                "queried_at must be an ISO-8601 UTC timestamp ending in Z"
            )
        try:
            datetime.fromisoformat(self.queried_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise EnterpriseContractError("queried_at is not a valid timestamp") from exc
        if not isinstance(self.redact_page_tokens, bool):
            raise EnterpriseContractError("redact_page_tokens must be a boolean")
        if self.pagination is not None and not isinstance(
            self.pagination, EnterprisePagination
        ):
            raise EnterpriseContractError(
                "pagination must be null or an EnterprisePagination"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "enterprise_id": self.enterprise_id,
            "device_id": self.device_id,
            "enrollment_mode": self.enrollment_mode,
            "operation": self.operation,
            "granted_scopes": list(self.granted_scopes),
            "queried_at": self.queried_at,
            "redact_page_tokens": self.redact_page_tokens,
            "pagination": self.pagination.to_dict()
            if self.pagination is not None
            else None,
        }


@dataclass(frozen=True)
class ParsedEnterpriseRecord:
    """One source-scoped Android Enterprise inventory record."""

    scope: EnterpriseQueryScope
    status: str
    partial_reasons: tuple[str, ...]
    managed_device_refs: tuple[Mapping[str, Any], ...]
    policy_capabilities: Mapping[str, Any]
    managed_applications: tuple[Mapping[str, Any], ...]
    excluded_personal_apps_count: int
    excluded_unverified_apps_count: int
    response_pagination: EnterprisePagination | None
    errors: tuple[Mapping[str, Any], ...]
    unverified_fields: tuple[str, ...]
    redacted_fields: tuple[str, ...]
    user_data_fields: tuple[str, ...]
    source_record_id: str
    source_payload_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": SOURCE,
            "source_record_id": self.source_record_id,
            "source_payload_sha256": self.source_payload_sha256,
            "schema_version": SCHEMA_VERSION,
            "collector_version": COLLECTOR_VERSION,
            "collection": "user_data",
            "query_scope": self.scope.to_dict(),
            "status": self.status,
            "inferred": False,
            "partial_reasons": list(self.partial_reasons),
            "managed_device_refs": [dict(item) for item in self.managed_device_refs],
            "policy_capabilities": dict(self.policy_capabilities),
            "managed_applications": [dict(app) for app in self.managed_applications],
            "excluded_personal_apps_count": self.excluded_personal_apps_count,
            "excluded_unverified_apps_count": self.excluded_unverified_apps_count,
            "response_pagination": self.response_pagination.to_dict()
            if self.response_pagination is not None
            else None,
            "errors": [dict(error) for error in self.errors],
            "unverified_fields": list(self.unverified_fields),
            "redacted_fields": list(self.redacted_fields),
            "user_data_fields": list(self.user_data_fields),
            "zero_device_control_commands": True,
            "passive_compute_opt_in_required": True,
        }


def _sanitize(value: Any, limit: int = policy.MAX_ERROR_DESCRIPTION) -> str:
    return " ".join(str(value).split())[:limit]


def _payload_sha256(response: Any) -> str:
    canonical = json.dumps(response, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _source_record_id(scope: EnterpriseQueryScope, payload_sha256: str) -> str:
    return f"android-enterprise:{scope.operation}:{payload_sha256[:16]}"


def _retain(
    payload: Mapping[str, Any], allowed: frozenset[str]
) -> tuple[dict[str, Any], set[str]]:
    retained = {key: payload[key] for key in sorted(payload) if key in allowed}
    dropped = {str(key) for key in payload if key not in allowed}
    return retained, dropped


def _redact_token(raw_token: str) -> str:
    if raw_token.startswith(_SAFE_TOKEN_PREFIXES):
        return raw_token
    digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()[:12]
    return f"REDACTED:{digest}"


def _user_data_paths(value: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, (Mapping, list, tuple)):
                paths.extend(_user_data_paths(item, path))
            elif policy.catalog_admission(path) == "user_data_only":
                paths.append(path)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            paths.extend(_user_data_paths(item, f"{prefix}[{index}]"))
    return paths


def _unique_preserve(items: Sequence[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return tuple(ordered)


def _record(
    scope: EnterpriseQueryScope,
    response: Any,
    *,
    status: str,
    partial_reasons: Sequence[str] = (),
    managed_device_refs: Sequence[Mapping[str, Any]] = (),
    policy_capabilities: Mapping[str, Any] | None = None,
    managed_applications: Sequence[Mapping[str, Any]] = (),
    excluded_personal_apps_count: int = 0,
    excluded_unverified_apps_count: int = 0,
    response_pagination: EnterprisePagination | None = None,
    errors: Sequence[Mapping[str, Any]] = (),
    unverified_fields: set[str] | Sequence[str] = (),
    redacted_fields: set[str] | Sequence[str] = (),
) -> ParsedEnterpriseRecord:
    if status not in STATUSES:
        raise EnterpriseContractError(f"unknown status {status!r}")
    payload_sha = _payload_sha256(response)
    provisional = {
        "query_scope": {
            "tenant_id": scope.tenant_id,
            "enterprise_id": scope.enterprise_id,
            "device_id": scope.device_id,
        },
        "managed_device_refs": [dict(item) for item in managed_device_refs],
        "policy_capabilities": dict(policy_capabilities or {}),
        "managed_applications": [dict(app) for app in managed_applications],
    }
    return ParsedEnterpriseRecord(
        scope=scope,
        status=status,
        partial_reasons=_unique_preserve(tuple(partial_reasons)),
        managed_device_refs=tuple(dict(item) for item in managed_device_refs),
        policy_capabilities=dict(policy_capabilities or {}),
        managed_applications=tuple(dict(app) for app in managed_applications),
        excluded_personal_apps_count=excluded_personal_apps_count,
        excluded_unverified_apps_count=excluded_unverified_apps_count,
        response_pagination=response_pagination,
        errors=tuple(dict(err) for err in errors),
        unverified_fields=tuple(sorted(set(unverified_fields))),
        redacted_fields=tuple(sorted(set(redacted_fields))),
        user_data_fields=tuple(sorted(_user_data_paths(provisional))),
        source_record_id=_source_record_id(scope, payload_sha),
        source_payload_sha256=payload_sha,
    )


def _parse_api_error(error_obj: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    code = error_obj.get("code")
    api_status = str(error_obj.get("status", "") or "").strip().upper()
    entry = {
        "code": code if isinstance(code, int) and not isinstance(code, bool) else None,
        "status": api_status or "UNKNOWN",
        "message": _sanitize(error_obj.get("message", "")),
    }
    if code in {401, 403} or api_status in {
        "PERMISSION_DENIED",
        "INSUFFICIENT_SCOPE",
        "UNAUTHENTICATED",
    }:
        return entry, REASON_INSUFFICIENT_SCOPE
    return entry, REASON_API_ERROR


def _is_retired_device(device: Mapping[str, Any], scope: EnterpriseQueryScope) -> bool:
    if scope.enrollment_mode == policy.RETIRED_ENROLLMENT:
        return True
    if device.get("retired") is True:
        return True
    for key in ("state", "appliedState", "enrollmentState"):
        val = device.get(key)
        if isinstance(val, str) and val.strip().upper() in policy.RETIRED_DEVICE_STATES:
            return True
    return False


def _validate_enrollment_consistency(
    device: Mapping[str, Any], scope: EnterpriseQueryScope
) -> bool:
    management_mode = str(device.get("managementMode", "") or "").strip().upper()
    ownership = str(device.get("ownership", "") or "").strip().upper()
    if scope.enrollment_mode == policy.WORK_PROFILE_BYOD:
        if management_mode == "DEVICE_OWNER" or ownership == "COMPANY_OWNED":
            return False
    elif scope.enrollment_mode == policy.FULLY_MANAGED:
        if management_mode == "PROFILE_OWNER" or ownership == "PERSONALLY_OWNED":
            return False
    elif scope.enrollment_mode == policy.DEDICATED_DEVICE:
        if management_mode == "PROFILE_OWNER" or ownership == "PERSONALLY_OWNED":
            return False
    return True


def _extract_policy_capabilities(
    raw_policy: Mapping[str, Any],
    scope: EnterpriseQueryScope,
    *,
    redacted: set[str],
    unverified: set[str],
) -> dict[str, Any]:
    retained, dropped = _retain(raw_policy, policy.POLICY_CAPABILITY_RETAINED)
    redacted |= dropped
    for key in _CORE_POLICY_CAPABILITY_KEYS:
        if key not in retained or retained[key] is None:
            unverified.add(f"policy_capabilities.{key}")
    retained["work_profile_isolated"] = scope.enrollment_mode in {
        policy.WORK_PROFILE_BYOD,
        policy.COPE,
    }
    retained["personal_apps_blocked"] = True
    retained["passive_compute_opt_in_required"] = True
    return retained


def _parse_single_device(
    device: Mapping[str, Any],
    scope: EnterpriseQueryScope,
    *,
    prefix: str,
    reasons: list[str],
    redacted: set[str],
    unverified: set[str],
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], int, int, bool]:
    """Parse one Android Enterprise Device object.

    Returns ``(device_ref, policy_caps, managed_apps, personal_count,
    unverified_app_count, retired)``.
    """
    retired = _is_retired_device(device, scope)
    retained_ref, dropped_ref = _retain(device, policy.DEVICE_REF_RETAINED)
    nested_keys = {"hardwareInfo", "softwareInfo", "applicationReports", "policyCapabilities", "policy"}
    redacted |= dropped_ref - nested_keys

    if retired:
        tombstone = {
            key: retained_ref[key]
            for key in (
                "name",
                "state",
                "appliedState",
                "managementMode",
                "ownership",
                "enrollmentTime",
                "lastStatusReportTime",
                "retiredAt",
                "retirementReason",
            )
            if key in retained_ref
        }
        tombstone["enrollment_status"] = "retired"
        if "retiredAt" not in tombstone:
            unverified.add(f"{prefix}.retiredAt")
        return tombstone, {}, [], 0, 0, True

    if not _validate_enrollment_consistency(device, scope):
        raise EnterpriseContractError(REASON_ENROLLMENT_MISMATCH)

    retained_ref["enrollment_status"] = "active"
    if "apiLevel" not in retained_ref or retained_ref["apiLevel"] is None:
        unverified.add(f"{prefix}.apiLevel")
    if "appliedPolicyVersion" not in retained_ref:
        unverified.add(f"{prefix}.appliedPolicyVersion")

    hw_raw = device.get("hardwareInfo")
    hw_retained: dict[str, Any] = {}
    if isinstance(hw_raw, Mapping):
        hw_retained, hw_dropped = _retain(hw_raw, policy.HARDWARE_INFO_RETAINED)
        redacted |= hw_dropped
        if scope.enrollment_mode in policy.BYOD_ENROLLMENT_MODES:
            withheld = set(hw_retained) & policy.HARDWARE_INFO_USER_DATA
            for key in withheld:
                del hw_retained[key]
            redacted |= withheld
            reasons.append(REASON_HARDWARE_WITHHELD)
            if withheld:
                reasons.append(REASON_UNEXPECTED_HARDWARE)
        for req_hw in ("manufacturer", "model"):
            if req_hw not in hw_retained or not hw_retained[req_hw]:
                unverified.add(f"{prefix}.hardwareInfo.{req_hw}")
    else:
        unverified.add(f"{prefix}.hardwareInfo")

    sw_raw = device.get("softwareInfo")
    sw_retained: dict[str, Any] = {}
    if isinstance(sw_raw, Mapping):
        sw_retained, sw_dropped = _retain(sw_raw, policy.SOFTWARE_INFO_RETAINED)
        redacted |= sw_dropped
        for req_sw in ("androidVersion", "securityPatchLevel"):
            if req_sw not in sw_retained or not sw_retained[req_sw]:
                unverified.add(f"{prefix}.softwareInfo.{req_sw}")
    else:
        unverified.add(f"{prefix}.softwareInfo")

    retained_ref["hardwareInfo"] = hw_retained
    retained_ref["softwareInfo"] = sw_retained

    policy_caps: dict[str, Any] = {}
    raw_policy = device.get("policyCapabilities")
    if not isinstance(raw_policy, Mapping):
        raw_policy = device.get("policy")
    if isinstance(raw_policy, Mapping):
        policy_caps = _extract_policy_capabilities(
            raw_policy, scope, redacted=redacted, unverified=unverified
        )

    apps_raw = device.get("applicationReports")
    managed_apps: list[dict[str, Any]] = []
    personal_count = 0
    unverified_apps_count = 0
    if apps_raw is not None:
        if not isinstance(apps_raw, list):
            raise EnterpriseContractError(REASON_INVALID_APPS)
        if len(apps_raw) > policy.MAX_APPLICATIONS_PER_DEVICE:
            apps_raw = apps_raw[: policy.MAX_APPLICATIONS_PER_DEVICE]
            reasons.append(REASON_APP_LIMIT)
        for app_index, app_entry in enumerate(apps_raw):
            if not isinstance(app_entry, Mapping):
                raise EnterpriseContractError(f"{REASON_APP_ITEM}[{app_index}]")
            classification = policy.classify_application_entry(app_entry)
            if classification == "personal":
                personal_count += 1
                continue
            if classification == "unverified":
                unverified_apps_count += 1
                unverified.add(f"{prefix}.applicationReports[{app_index}].applicationSource")
                continue
            app_retained, app_dropped = _retain(app_entry, policy.MANAGED_APP_RETAINED)
            redacted |= app_dropped
            managed_apps.append(app_retained)

    return (
        retained_ref,
        policy_caps,
        managed_apps,
        personal_count,
        unverified_apps_count,
        False,
    )


def _resolve_pagination(
    response: Mapping[str, Any],
    scope: EnterpriseQueryScope,
    reasons: list[str],
    redacted: set[str],
) -> EnterprisePagination | None:
    raw_token = response.get("nextPageToken")
    token_redacted = False
    stored_token: str | None = None

    if isinstance(raw_token, str) and raw_token:
        if scope.redact_page_tokens:
            stored_token = _redact_token(raw_token)
            token_redacted = True
            redacted.add("nextPageToken")
            reasons.append(REASON_PAGE_TOKEN_REDACTED)
        else:
            stored_token = raw_token

    if scope.pagination is None and stored_token is None and raw_token is None:
        return None

    if scope.pagination is not None:
        effective_token = stored_token
        effective_redacted = token_redacted or scope.pagination.token_redacted
        if effective_token is None and scope.pagination.next_token is not None:
            if scope.redact_page_tokens:
                effective_token = _redact_token(scope.pagination.next_token)
                effective_redacted = True
            else:
                effective_token = scope.pagination.next_token
        return EnterprisePagination(
            page_index=scope.pagination.page_index,
            page_size=scope.pagination.page_size,
            total=scope.pagination.total,
            next_token=effective_token,
            token_redacted=effective_redacted,
        )

    return EnterprisePagination(
        page_index=0,
        page_size=policy.MAX_DEVICES_PER_PAGE,
        total=None,
        next_token=stored_token,
        token_redacted=token_redacted,
    )


def parse_enterprise_response(
    response: Any, scope: EnterpriseQueryScope
) -> ParsedEnterpriseRecord:
    """Parse one recorded Android Enterprise read-only response under scope."""
    if not isinstance(scope, EnterpriseQueryScope):
        raise EnterpriseContractError("scope must be an EnterpriseQueryScope")

    if policy.classify_operation(scope.operation) != "readonly":
        return _record(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_WRITE_OR_CONTROL,),
        )

    if scope.enrollment_mode == policy.UNKNOWN_ENROLLMENT:
        return _record(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_UNSUPPORTED_ENROLLMENT,),
        )

    scope_verdict = policy.evaluate_admin_scopes(scope.operation, scope.granted_scopes)
    if scope_verdict == "write_scope_disallowed":
        return _record(
            scope,
            response,
            status=STATUS_DENIED,
            partial_reasons=(REASON_WRITE_SCOPE_DISALLOWED,),
        )
    if scope_verdict != "allowed":
        return _record(
            scope,
            response,
            status=STATUS_DENIED,
            partial_reasons=(REASON_INSUFFICIENT_SCOPE,),
        )

    if not isinstance(response, Mapping):
        return _record(
            scope,
            response,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_RESPONSE_NOT_OBJECT,),
        )

    if isinstance(response.get("error"), Mapping):
        err_entry, reason = _parse_api_error(response["error"])
        return _record(
            scope,
            response,
            status=STATUS_DENIED,
            partial_reasons=(reason,),
            errors=(err_entry,),
        )

    reasons: list[str] = []
    redacted: set[str] = set()
    unverified: set[str] = set()

    for sensitive_key in (
        "authToken",
        "bearerToken",
        "enrollmentToken",
        "pushNotificationToken",
        "userEmail",
        "accountName",
    ):
        if sensitive_key in response:
            redacted.add(sensitive_key)

    if scope.operation == "enterprises.policies.get":
        raw_policy = response.get("policy") if isinstance(response.get("policy"), Mapping) else response
        if "name" not in raw_policy and "version" not in raw_policy and "cameraDisabled" not in raw_policy:
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_POLICY,),
            )
        policy_caps = _extract_policy_capabilities(
            raw_policy, scope, redacted=redacted, unverified=unverified
        )
        status_value = STATUS_PARTIAL if reasons else STATUS_COMPLETE
        return _record(
            scope,
            response,
            status=status_value,
            partial_reasons=reasons,
            policy_capabilities=policy_caps,
            unverified_fields=unverified,
            redacted_fields=redacted,
        )

    if scope.operation == "enterprises.devices.get":
        raw_device = response.get("device") if isinstance(response.get("device"), Mapping) else response
        if "name" not in raw_device and "state" not in raw_device and "managementMode" not in raw_device:
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_DEVICE_NOT_OBJECT,),
            )
        try:
            ref, policy_caps, apps, p_count, u_count, is_retired = _parse_single_device(
                raw_device,
                scope,
                prefix="device",
                reasons=reasons,
                redacted=redacted,
                unverified=unverified,
            )
        except EnterpriseContractError as exc:
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(str(exc),),
                redacted_fields=redacted,
            )
        if p_count > 0:
            reasons.append(REASON_PERSONAL_APPS_EXCLUDED)
        if is_retired:
            reasons.append(REASON_RETIRED)
            return _record(
                scope,
                response,
                status=STATUS_RETIRED,
                partial_reasons=reasons,
                managed_device_refs=(ref,),
                excluded_personal_apps_count=p_count,
                excluded_unverified_apps_count=u_count,
                unverified_fields=unverified,
                redacted_fields=redacted,
            )
        status_value = STATUS_PARTIAL if reasons else STATUS_COMPLETE
        return _record(
            scope,
            response,
            status=status_value,
            partial_reasons=reasons,
            managed_device_refs=(ref,),
            policy_capabilities=policy_caps,
            managed_applications=apps,
            excluded_personal_apps_count=p_count,
            excluded_unverified_apps_count=u_count,
            unverified_fields=unverified,
            redacted_fields=redacted,
        )

    # enterprises.devices.list
    raw_devices = response.get("devices")
    if not isinstance(raw_devices, list):
        return _record(
            scope,
            response,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_MISSING_DEVICES,),
            redacted_fields=redacted,
        )

    response_pagination = _resolve_pagination(response, scope, reasons, redacted)
    if len(raw_devices) > policy.MAX_DEVICES_PER_PAGE:
        raw_devices = raw_devices[: policy.MAX_DEVICES_PER_PAGE]
        reasons.append(REASON_DEVICE_LIMIT)

    refs: list[dict[str, Any]] = []
    merged_policy_caps: dict[str, Any] = {}
    all_apps: list[dict[str, Any]] = []
    total_personal = 0
    total_unverified_apps = 0
    retired_count = 0

    for idx, item in enumerate(raw_devices):
        if not isinstance(item, Mapping):
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(f"{REASON_DEVICE_NOT_OBJECT}[{idx}]",),
                redacted_fields=redacted,
            )
        try:
            ref, caps, apps, p_count, u_count, is_retired = _parse_single_device(
                item,
                scope,
                prefix=f"devices[{idx}]",
                reasons=reasons,
                redacted=redacted,
                unverified=unverified,
            )
        except EnterpriseContractError as exc:
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(str(exc),),
                redacted_fields=redacted,
            )
        refs.append(ref)
        if caps and not merged_policy_caps:
            merged_policy_caps = caps
        all_apps.extend(apps)
        total_personal += p_count
        total_unverified_apps += u_count
        if is_retired:
            retired_count += 1

    if total_personal > 0:
        reasons.append(REASON_PERSONAL_APPS_EXCLUDED)

    if refs and retired_count == len(refs):
        reasons.append(REASON_RETIRED)
        return _record(
            scope,
            response,
            status=STATUS_RETIRED,
            partial_reasons=reasons,
            managed_device_refs=refs,
            excluded_personal_apps_count=total_personal,
            excluded_unverified_apps_count=total_unverified_apps,
            response_pagination=response_pagination,
            unverified_fields=unverified,
            redacted_fields=redacted,
        )

    if scope.enrollment_mode == policy.RETIRED_ENROLLMENT and not refs:
        reasons.append(REASON_RETIRED)
        return _record(
            scope,
            response,
            status=STATUS_RETIRED,
            partial_reasons=reasons,
            response_pagination=response_pagination,
            unverified_fields=unverified,
            redacted_fields=redacted,
        )

    if retired_count > 0:
        reasons.append(REASON_RETIRED_PRESENT)

    status_value = STATUS_PARTIAL if reasons else STATUS_COMPLETE
    return _record(
        scope,
        response,
        status=status_value,
        partial_reasons=reasons,
        managed_device_refs=refs,
        policy_capabilities=merged_policy_caps,
        managed_applications=all_apps,
        excluded_personal_apps_count=total_personal,
        excluded_unverified_apps_count=total_unverified_apps,
        response_pagination=response_pagination,
        unverified_fields=unverified,
        redacted_fields=redacted,
    )


def replay_paginated_devices(
    pages: Sequence[tuple[EnterpriseQueryScope, Mapping[str, Any]]],
) -> dict[str, Any]:
    """Replay a multi-page ``enterprises.devices.list`` sequence and verify continuity."""
    if not pages:
        raise EnterpriseContractError("pages must be a non-empty sequence")
    records: list[ParsedEnterpriseRecord] = []
    all_refs: list[dict[str, Any]] = []
    all_apps: list[dict[str, Any]] = []
    redacted_union: set[str] = set()
    total_personal_excluded = 0
    total_unverified_excluded = 0

    for expected_index, (scope, response) in enumerate(pages):
        if scope.operation != "enterprises.devices.list":
            raise EnterpriseContractError(
                "replay_paginated_devices requires enterprises.devices.list"
            )
        if scope.pagination is None or scope.pagination.page_index != expected_index:
            raise EnterpriseContractError(
                f"expected contiguous page_index {expected_index}"
            )
        record = parse_enterprise_response(response, scope)
        if record.status in {STATUS_DENIED, STATUS_UNSUPPORTED, STATUS_MALFORMED}:
            raise EnterpriseContractError(
                f"page {expected_index} failed closed with status {record.status}"
            )
        is_last = expected_index == len(pages) - 1
        next_token = (
            record.response_pagination.next_token
            if record.response_pagination is not None
            else None
        )
        if not is_last and not next_token:
            raise EnterpriseContractError(
                f"non-terminal page {expected_index} missing next_token"
            )
        if is_last and next_token is not None:
            raise EnterpriseContractError("terminal page must have next_token=None")
        records.append(record)
        all_refs.extend(dict(item) for item in record.managed_device_refs)
        all_apps.extend(dict(app) for app in record.managed_applications)
        redacted_union.update(record.redacted_fields)
        total_personal_excluded += record.excluded_personal_apps_count
        total_unverified_excluded += record.excluded_unverified_apps_count

    return {
        "page_count": len(records),
        "records": records,
        "managed_device_refs": all_refs,
        "managed_applications": all_apps,
        "excluded_personal_apps_count": total_personal_excluded,
        "excluded_unverified_apps_count": total_unverified_excluded,
        "redacted_fields": sorted(redacted_union),
        "terminal_next_token": None,
    }


def catalog_projection(record: ParsedEnterpriseRecord) -> dict[str, Any]:
    """Emit only catalog-safe product & managed-software metadata; reject unit IDs."""
    if not isinstance(record, ParsedEnterpriseRecord):
        raise EnterpriseContractError("record must be a ParsedEnterpriseRecord")
    if record.status in {
        STATUS_RETIRED,
        STATUS_DENIED,
        STATUS_UNSUPPORTED,
        STATUS_MALFORMED,
    }:
        return {
            "hardware_catalog": [],
            "software_catalog": {"operating_systems": [], "managed_applications": []},
        }

    hardware_entries: list[dict[str, Any]] = []
    os_entries: list[dict[str, Any]] = []
    for ref in record.managed_device_refs:
        if ref.get("enrollment_status") == "retired":
            continue
        hw_info = ref.get("hardwareInfo")
        if isinstance(hw_info, Mapping):
            hw_item = {
                key: hw_info[key]
                for key in ("brand", "manufacturer", "model", "hardware")
                if key in hw_info
            }
            if hw_item:
                hardware_entries.append(hw_item)
        sw_info = ref.get("softwareInfo")
        os_item: dict[str, Any] = {}
        if isinstance(sw_info, Mapping):
            os_item.update(
                {
                    key: sw_info[key]
                    for key in (
                        "androidVersion",
                        "androidBuildNumber",
                        "androidBuildTime",
                        "securityPatchLevel",
                        "bootloaderVersion",
                        "deviceKernelVersion",
                    )
                    if key in sw_info
                }
            )
        if "apiLevel" in ref and ref["apiLevel"] is not None:
            os_item["apiLevel"] = ref["apiLevel"]
        if os_item:
            os_entries.append(os_item)

    app_entries = [
        {
            key: app[key]
            for key in (
                "packageName",
                "displayName",
                "versionName",
                "versionCode",
                "applicationSource",
                "state",
            )
            if key in app
        }
        for app in record.managed_applications
    ]

    projection = {
        "hardware_catalog": hardware_entries,
        "software_catalog": {
            "operating_systems": os_entries,
            "managed_applications": app_entries,
        },
    }
    for path in _user_data_paths(projection):
        raise EnterpriseContractError(
            f"catalog projection would carry user_data field {path!r}"
        )
    return projection


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic Android Enterprise fixture."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise EnterpriseContractError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EnterpriseContractError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate fixture structure, pinned metadata, scopes, and required categories."""
    if not isinstance(document, Mapping):
        raise EnterpriseContractError("fixture must be an object")
    keys = set(document)
    if keys - FIXTURE_FIELDS:
        raise EnterpriseContractError(
            f"unknown fixture fields: {sorted(keys - FIXTURE_FIELDS)}"
        )
    if FIXTURE_FIELDS - keys:
        raise EnterpriseContractError(
            f"missing fixture fields: {sorted(FIXTURE_FIELDS - keys)}"
        )
    if document["synthetic"] is not True:
        raise EnterpriseContractError("fixture must be labeled synthetic")
    if (
        not isinstance(document["description"], str)
        or not document["description"].strip()
    ):
        raise EnterpriseContractError("description must be a non-empty string")

    meta = document["android_enterprise"]
    if not isinstance(meta, Mapping) or set(meta) != META_FIELDS:
        raise EnterpriseContractError(
            f"android_enterprise must have exactly {sorted(META_FIELDS)}"
        )
    if meta["documentation_root"] != policy.ANDROID_ENTERPRISE_DOCUMENTATION_ROOT:
        raise EnterpriseContractError(
            "android_enterprise.documentation_root does not match the pin"
        )
    if meta["read_at"] != policy.DOCUMENTATION_READ_AT:
        raise EnterpriseContractError(
            "android_enterprise.read_at does not match the pin"
        )
    if meta["pinned_platform"] != policy.PINNED_PLATFORM:
        raise EnterpriseContractError(
            "android_enterprise.pinned_platform does not match the pin"
        )
    if meta["project_platform"] != policy.PROJECT_PLATFORM:
        raise EnterpriseContractError(
            "android_enterprise.project_platform does not match the policy"
        )
    if meta["platform_matrix_status"] != policy.PLATFORM_MATRIX_STATUS:
        raise EnterpriseContractError(
            "android_enterprise.platform_matrix_status does not match the policy"
        )

    base = document["base_scope"]
    if not isinstance(base, Mapping):
        raise EnterpriseContractError("base_scope must be an object")
    scope_fields = {
        "tenant_id",
        "enterprise_id",
        "device_id",
        "enrollment_mode",
        "granted_scopes",
        "queried_at",
        "redact_page_tokens",
        "pagination",
    }
    if set(base) != scope_fields:
        raise EnterpriseContractError(
            f"base_scope must have exactly {sorted(scope_fields)}"
        )

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise EnterpriseContractError("cases must be a non-empty list")
    ids: set[str] = set()
    tags: set[str] = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        if not isinstance(raw, Mapping):
            raise EnterpriseContractError(f"{where} must be an object")
        c_keys = set(raw)
        if CASE_FIELDS - c_keys:
            raise EnterpriseContractError(
                f"{where} missing fields: {sorted(CASE_FIELDS - c_keys)}"
            )
        if c_keys - CASE_FIELDS - CASE_OPTIONAL_FIELDS:
            raise EnterpriseContractError(
                f"{where} has unknown fields: {sorted(c_keys - CASE_FIELDS - CASE_OPTIONAL_FIELDS)}"
            )
        case_id = raw["id"]
        if not isinstance(case_id, str) or not _CASE_ID.fullmatch(case_id):
            raise EnterpriseContractError(f"{where}.id must be kebab-case")
        if case_id in ids:
            raise EnterpriseContractError(f"{where}.id is duplicated")
        ids.add(case_id)
        if not isinstance(raw["operation"], str) or not raw["operation"]:
            raise EnterpriseContractError(f"{where}.operation must be a non-empty string")
        if not isinstance(raw["scope"], Mapping):
            raise EnterpriseContractError(f"{where}.scope must be an object")
        if raw["scope"].keys() - scope_fields:
            raise EnterpriseContractError(f"{where}.scope has unknown fields")
        expected = raw["expected"]
        if not isinstance(expected, Mapping) or set(expected) != EXPECTED_FIELDS:
            raise EnterpriseContractError(
                f"{where}.expected must have exactly {sorted(EXPECTED_FIELDS)}"
            )
        if expected["status"] not in STATUSES:
            raise EnterpriseContractError(f"{where}.expected.status is unknown")
        for name in (
            "partial_reasons",
            "unverified_fields",
            "redacted_fields",
            "user_data_fields",
        ):
            if not isinstance(expected[name], list) or not all(
                isinstance(v, str) for v in expected[name]
            ):
                raise EnterpriseContractError(
                    f"{where}.expected.{name} must be a list of strings"
                )
        for name in ("managed_device_refs", "managed_applications"):
            if not isinstance(expected[name], list):
                raise EnterpriseContractError(f"{where}.expected.{name} must be a list")
        if not isinstance(expected["policy_capabilities"], Mapping):
            raise EnterpriseContractError(
                f"{where}.expected.policy_capabilities must be an object"
            )
        for name in ("excluded_personal_apps_count", "excluded_unverified_apps_count"):
            val = expected[name]
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise EnterpriseContractError(
                    f"{where}.expected.{name} must be an integer >= 0"
                )
        case_tags = raw["tags"]
        if not isinstance(case_tags, list) or not all(
            isinstance(tag, str) and tag in TAGS for tag in case_tags
        ):
            raise EnterpriseContractError(f"{where}.tags are invalid")
        tags.update(case_tags)
    if REQUIRED_TAGS - tags:
        raise EnterpriseContractError(
            f"missing required replay categories: {sorted(REQUIRED_TAGS - tags)}"
        )
    return document


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the replay cases as Markdown."""
    lines = [
        "| case | operation | enrollment | status | page |",
        "|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        scope = case["scope"]
        page = ""
        if isinstance(scope.get("pagination"), Mapping):
            page = str(scope["pagination"].get("page_index"))
        lines.append(
            f"| `{case['id']}` | {case['operation']} | "
            f"{scope.get('enrollment_mode', fixture['base_scope']['enrollment_mode'])} | "
            f"{case['expected']['status']} | {page} |"
        )
    return "\n".join(lines)
