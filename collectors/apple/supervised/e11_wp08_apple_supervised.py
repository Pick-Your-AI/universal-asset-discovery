"""Qualify Apple supervised enrollment capabilities for exact query and OS.

Stdlib only (Python 3.12+). 100% offline: evaluates recorded synthetic MDM
inventory responses against an authoritative ``PermissionRecord`` and exact
``QueryContext`` (command, platform, os_version, queried_at).

Key invariants:
- Authoritative permission record selects supervised-only fields ONLY when
  active, non-revoked, non-expired enrollment proves supervision.
- Unknown, unverified, unmanaged, expired, or revoked supervision fails closed.
- Unit identifiers and unit-scoped supervision/security states remain inside
  ``user_data``; ``catalog_projection()`` emits only ``catalog_safe`` fields.
- Zero device-control commands; passive discovery only (ADR 0002).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

try:
    import e11_wp08_supervised_policy as policy
except ImportError:  # pragma: no cover - fallback when loaded via file location
    _POLICY_PATH = Path(__file__).resolve().with_name("e11_wp08_supervised_policy.py")
    _SPEC = importlib.util.spec_from_file_location(
        "e11_wp08_supervised_policy", _POLICY_PATH
    )
    if _SPEC is None or _SPEC.loader is None:
        raise ImportError(f"cannot load policy module at {_POLICY_PATH}")
    _MOD = importlib.util.module_from_spec(_SPEC)
    sys.modules[_SPEC.name] = _MOD
    _SPEC.loader.exec_module(_MOD)
    policy = _MOD

SCHEMA_VERSION = "1.0.0"
SOURCE = "apple_supervised_mdm"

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

QUALIFICATION_AUTHORIZED = "authorized"
QUALIFICATION_DENIED = "denied"
QUALIFICATION_UNSUPPORTED = "unsupported"

REASON_DEVICE_CONTROL = "device_control_or_unknown_command"
REASON_PERMISSION_SCOPE_MISMATCH = "permission_scope_mismatch"
REASON_OS_CONTEXT_MISMATCH = "os_context_mismatch"
REASON_OUTSIDE_PROJECT_MATRIX = "outside_project_platform_matrix"
REASON_UNSUPPORTED_OS = "unsupported_os"
REASON_OS_BELOW_COMMAND_MIN = "os_version_below_command_minimum"
REASON_ENROLLMENT_REVOKED = "enrollment_revoked"
REASON_PERMISSION_EXPIRED = "permission_expired"
REASON_UNVERIFIED_ENROLLMENT = "unverified_enrollment"
REASON_UNKNOWN_SUPERVISION = "unknown_supervision_fail_closed"
REASON_UNMANAGED_DEVICE = "unmanaged_device"
REASON_MISSING_ENROLLMENT_ID = "missing_enrollment_id"
REASON_SUPERVISION_CONTRADICTION = "supervision_contradiction"
REASON_MANAGED_APPS_ONLY = "managed_apps_only_required"
REASON_HARDWARE_WITHHELD = "hardware_identifiers_withheld"
REASON_UNEXPECTED_HARDWARE = "unexpected_hardware_identifiers"
REASON_UNEXPECTED_SUPERVISED_FIELDS = "unexpected_supervised_fields_redacted"
REASON_MISSING_UDID = "missing_udid"
REASON_RESPONSE_NOT_OBJECT = "response_not_an_object"
REASON_UNKNOWN_STATUS = "unknown_response_status"
REASON_ERROR_CHAIN = "error_chain"
REASON_ERROR_STATUS = "error_status"
REASON_NOT_NOW = "not_now"
REASON_IDLE = "idle_status"
REASON_COMMAND_FORMAT = "command_format_error"
REASON_MISSING_QUERY_RESPONSES = "missing_query_responses"
REASON_MISSING_APP_LIST = "missing_installed_application_list"
REASON_MISSING_SECURITY_INFO = "missing_security_info"
REASON_APPLICATION_ITEM = "application_item_not_an_object"
REASON_APPLICATION_LIMIT = "application_limit"

REQUIRED_TAGS = frozenset(
    {"supervised", "unmanaged", "unverified", "revocation", "unknown", "os_boundary"}
)
TAGS = REQUIRED_TAGS | frozenset(
    {
        "byod",
        "device_unsupervised",
        "contradiction",
        "expired",
        "denied",
        "unsupported",
        "redacted",
        "deferred",
        "partial",
        "malformed",
    }
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_OS_VERSION_RE = re.compile(r"^(0|[1-9]\d*)(?:\.(0|[1-9]\d*)){0,2}$")
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "apple_supervised",
        "base_permission",
        "base_query",
        "cases",
    }
)
APPLE_SUPERVISED_META_FIELDS = frozenset(
    {
        "documentation_root",
        "supervision_guide",
        "read_at",
        "project_platforms",
        "platform_matrix_status",
    }
)
CASE_FIELDS = frozenset(
    {"id", "permission", "query", "response", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"notes", "revocation_step"})
EXPECTED_FIELDS = frozenset(
    {
        "status",
        "supervised_fields_allowed",
        "selected_fields",
        "excluded_supervised_fields",
        "unsupported_for_os_fields",
        "partial_reasons",
        "retained_payload_fields",
        "redacted_fields",
        "user_data_fields",
    }
)


class SupervisedContractError(ValueError):
    """Raised when a permission record, query context, or fixture violates the contract."""


def _parse_utc(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise SupervisedContractError(
            f"{field_name} must be an ISO-8601 UTC timestamp ending in Z"
        )
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SupervisedContractError(
            f"{field_name} is not a valid timestamp"
        ) from exc


def parse_os_version(version: Any) -> tuple[int, int, int]:
    """Parse an Apple OS version string (e.g. '18.2', '10.14.4') into a 3-tuple."""
    if not isinstance(version, str) or not _OS_VERSION_RE.fullmatch(version):
        raise SupervisedContractError(
            f"os_version must be 1..3 dot-separated integers, got {version!r}"
        )
    parts = [int(p) for p in version.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


@dataclass(frozen=True)
class PermissionRecord:
    """Authoritative enrollment/permission record stored in user_data."""

    permission_record_id: str
    tenant_id: str
    device_id: str
    enrollment_id: str | None
    platform: str
    os_version: str
    enrollment_mode: str
    permission_state: str
    supervision_proven: bool | None
    supervision_proof: str
    issued_at: str
    verified_at: str | None
    expires_at: str | None
    revoked_at: str | None
    revocation_reason: str | None
    source_id: str
    passive_only: bool = True
    compute_opt_in_granted: bool = False

    def __post_init__(self) -> None:
        if (
            not isinstance(self.permission_record_id, str)
            or not self.permission_record_id.strip()
        ):
            raise SupervisedContractError(
                "permission_record_id must be a non-empty string"
            )
        if not isinstance(self.tenant_id, str) or not _UUID_RE.fullmatch(
            self.tenant_id
        ):
            raise SupervisedContractError("permission.tenant_id must be a lowercase UUID")
        if not isinstance(self.device_id, str) or not _UUID_RE.fullmatch(
            self.device_id
        ):
            raise SupervisedContractError("permission.device_id must be a lowercase UUID")
        if self.enrollment_id is not None and (
            not isinstance(self.enrollment_id, str) or not self.enrollment_id.strip()
        ):
            raise SupervisedContractError(
                "permission.enrollment_id must be null or a non-empty string"
            )
        if not isinstance(self.platform, str) or not self.platform:
            raise SupervisedContractError("permission.platform must be a non-empty string")
        parse_os_version(self.os_version)
        if self.enrollment_mode not in policy.ENROLLMENT_MODES:
            raise SupervisedContractError(
                f"unsupported permission.enrollment_mode {self.enrollment_mode!r}"
            )
        if self.permission_state not in policy.PERMISSION_STATES:
            raise SupervisedContractError(
                f"unsupported permission.permission_state {self.permission_state!r}"
            )
        if self.supervision_proven is not None and not isinstance(
            self.supervision_proven, bool
        ):
            raise SupervisedContractError(
                "permission.supervision_proven must be null or a boolean"
            )
        if self.supervision_proof not in policy.SUPERVISION_ALL_PROOFS:
            raise SupervisedContractError(
                f"unsupported permission.supervision_proof {self.supervision_proof!r}"
            )
        _parse_utc(self.issued_at, "permission.issued_at")
        if self.verified_at is not None:
            _parse_utc(self.verified_at, "permission.verified_at")
        if self.expires_at is not None:
            _parse_utc(self.expires_at, "permission.expires_at")
        if self.revoked_at is not None:
            _parse_utc(self.revoked_at, "permission.revoked_at")
        if self.revocation_reason is not None and not isinstance(
            self.revocation_reason, str
        ):
            raise SupervisedContractError(
                "permission.revocation_reason must be null or a string"
            )
        if not isinstance(self.source_id, str) or not _UUID_RE.fullmatch(
            self.source_id
        ):
            raise SupervisedContractError("permission.source_id must be a lowercase UUID")
        if self.passive_only is not True:
            raise SupervisedContractError("permission.passive_only must be true")
        if self.compute_opt_in_granted is not False:
            raise SupervisedContractError(
                "permission.compute_opt_in_granted must be false for passive discovery"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "permission_record_id": self.permission_record_id,
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "enrollment_id": self.enrollment_id,
            "platform": self.platform,
            "os_version": self.os_version,
            "enrollment_mode": self.enrollment_mode,
            "permission_state": self.permission_state,
            "supervision_proven": self.supervision_proven,
            "supervision_proof": self.supervision_proof,
            "issued_at": self.issued_at,
            "verified_at": self.verified_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason,
            "source_id": self.source_id,
            "passive_only": self.passive_only,
            "compute_opt_in_granted": self.compute_opt_in_granted,
        }


@dataclass(frozen=True)
class QueryContext:
    """Exact MDM query and OS context for qualification."""

    tenant_id: str
    device_id: str
    command: str
    platform: str
    os_version: str
    queried_at: str
    managed_apps_only: bool | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not _UUID_RE.fullmatch(
            self.tenant_id
        ):
            raise SupervisedContractError("query.tenant_id must be a lowercase UUID")
        if not isinstance(self.device_id, str) or not _UUID_RE.fullmatch(
            self.device_id
        ):
            raise SupervisedContractError("query.device_id must be a lowercase UUID")
        if not isinstance(self.command, str) or not self.command:
            raise SupervisedContractError("query.command must be a non-empty string")
        if not isinstance(self.platform, str) or not self.platform:
            raise SupervisedContractError("query.platform must be a non-empty string")
        parse_os_version(self.os_version)
        _parse_utc(self.queried_at, "query.queried_at")
        if self.managed_apps_only is not None and not isinstance(
            self.managed_apps_only, bool
        ):
            raise SupervisedContractError(
                "query.managed_apps_only must be null or a boolean"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "command": self.command,
            "platform": self.platform,
            "os_version": self.os_version,
            "queried_at": self.queried_at,
            "managed_apps_only": self.managed_apps_only,
        }


@dataclass(frozen=True)
class QualifiedCapabilitySet:
    """Outcome of qualifying exact query + OS against a PermissionRecord."""

    disposition: str
    supervised_fields_allowed: bool
    selected_fields: tuple[str, ...]
    excluded_supervised_fields: tuple[str, ...]
    withheld_device_fields: tuple[str, ...]
    unsupported_for_os_fields: Mapping[str, str]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition,
            "supervised_fields_allowed": self.supervised_fields_allowed,
            "selected_fields": list(self.selected_fields),
            "excluded_supervised_fields": list(self.excluded_supervised_fields),
            "withheld_device_fields": list(self.withheld_device_fields),
            "unsupported_for_os_fields": dict(self.unsupported_for_os_fields),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class SupervisedEvaluationRecord:
    """Source-scoped user_data record produced from evaluating a query response."""

    source_record_id: str
    permission: PermissionRecord
    query: QueryContext
    qualification: QualifiedCapabilitySet
    status: str
    partial_reasons: tuple[str, ...]
    device_information: Mapping[str, Any]
    installed_applications: tuple[Mapping[str, Any], ...]
    security_info: Mapping[str, Any]
    enrollment_identifiers: Mapping[str, Any]
    errors: tuple[Mapping[str, Any], ...]
    retained_payload_fields: tuple[str, ...]
    redacted_fields: tuple[str, ...]
    user_data_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": SOURCE,
            "source_record_id": self.source_record_id,
            "collection": "user_data",
            "platform_matrix_status": policy.PLATFORM_MATRIX_STATUS,
            "permission_record": self.permission.to_dict(),
            "query_context": self.query.to_dict(),
            "qualification": self.qualification.to_dict(),
            "status": self.status,
            "supervised_fields_allowed": self.qualification.supervised_fields_allowed,
            "selected_fields": list(self.qualification.selected_fields),
            "excluded_supervised_fields": list(
                self.qualification.excluded_supervised_fields
            ),
            "unsupported_for_os_fields": dict(
                self.qualification.unsupported_for_os_fields
            ),
            "partial_reasons": list(self.partial_reasons),
            "device_information": dict(self.device_information),
            "installed_applications": [
                dict(app) for app in self.installed_applications
            ],
            "security_info": dict(self.security_info),
            "enrollment_identifiers": dict(self.enrollment_identifiers),
            "errors": [dict(err) for err in self.errors],
            "retained_payload_fields": list(self.retained_payload_fields),
            "redacted_fields": list(self.redacted_fields),
            "user_data_fields": list(self.user_data_fields),
            "zero_device_control_commands": True,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
        }


def revoke_permission(
    permission: PermissionRecord, *, revoked_at: str, reason: str
) -> PermissionRecord:
    """Return a terminally revoked copy of ``permission``."""
    if not isinstance(permission, PermissionRecord):
        raise SupervisedContractError("permission must be a PermissionRecord")
    _parse_utc(revoked_at, "revoked_at")
    if not isinstance(reason, str) or not reason.strip():
        raise SupervisedContractError("revocation reason must be a non-empty string")
    return replace(
        permission,
        permission_state=policy.PERMISSION_REVOKED,
        supervision_proven=False,
        supervision_proof="revoked",
        revoked_at=revoked_at,
        revocation_reason=reason.strip(),
    )


def _fail_closed(
    disposition: str, reason: str
) -> QualifiedCapabilitySet:
    return QualifiedCapabilitySet(
        disposition=disposition,
        supervised_fields_allowed=False,
        selected_fields=(),
        excluded_supervised_fields=(),
        withheld_device_fields=(),
        unsupported_for_os_fields={},
        reasons=(reason,),
    )


def qualify_capabilities(
    permission: PermissionRecord, query: QueryContext
) -> QualifiedCapabilitySet:
    """Qualify exact query + OS capabilities against the authoritative PermissionRecord."""
    if not isinstance(permission, PermissionRecord):
        raise SupervisedContractError("permission must be a PermissionRecord")
    if not isinstance(query, QueryContext):
        raise SupervisedContractError("query must be a QueryContext")

    if policy.classify_command(query.command) != "inventory":
        return _fail_closed(QUALIFICATION_UNSUPPORTED, REASON_DEVICE_CONTROL)

    if (
        permission.tenant_id != query.tenant_id
        or permission.device_id != query.device_id
    ):
        return _fail_closed(QUALIFICATION_DENIED, REASON_PERMISSION_SCOPE_MISMATCH)

    query_os = parse_os_version(query.os_version)
    perm_os = parse_os_version(permission.os_version)
    if permission.platform != query.platform or perm_os != query_os:
        return _fail_closed(QUALIFICATION_DENIED, REASON_OS_CONTEXT_MISMATCH)

    if query.platform in policy.NON_PROJECT_APPLE_PLATFORMS:
        return _fail_closed(QUALIFICATION_UNSUPPORTED, REASON_OUTSIDE_PROJECT_MATRIX)
    if query.platform not in policy.PROJECT_PLATFORMS:
        return _fail_closed(QUALIFICATION_UNSUPPORTED, REASON_UNSUPPORTED_OS)

    cmd_min = policy.COMMAND_MIN_OS[query.command][query.platform]
    if query_os < cmd_min:
        return _fail_closed(QUALIFICATION_UNSUPPORTED, REASON_OS_BELOW_COMMAND_MIN)

    # Authoritative permission lifecycle & supervision proof checks (fail closed).
    if (
        permission.permission_state == policy.PERMISSION_REVOKED
        or permission.revoked_at is not None
        or permission.supervision_proof == "revoked"
    ):
        return _fail_closed(QUALIFICATION_DENIED, REASON_ENROLLMENT_REVOKED)

    queried_dt = _parse_utc(query.queried_at, "query.queried_at")
    if permission.permission_state == policy.PERMISSION_EXPIRED:
        return _fail_closed(QUALIFICATION_DENIED, REASON_PERMISSION_EXPIRED)
    if permission.expires_at is not None:
        expires_dt = _parse_utc(permission.expires_at, "permission.expires_at")
        if queried_dt >= expires_dt:
            return _fail_closed(QUALIFICATION_DENIED, REASON_PERMISSION_EXPIRED)

    if permission.enrollment_mode == policy.ENROLLMENT_UNMANAGED:
        return _fail_closed(QUALIFICATION_UNSUPPORTED, REASON_UNMANAGED_DEVICE)

    if (
        permission.permission_state == policy.PERMISSION_UNKNOWN
        or permission.enrollment_mode == policy.ENROLLMENT_UNKNOWN
        or permission.supervision_proven is None
        or permission.supervision_proof == "unknown"
    ):
        return _fail_closed(QUALIFICATION_UNSUPPORTED, REASON_UNKNOWN_SUPERVISION)

    if (
        permission.permission_state == policy.PERMISSION_UNVERIFIED
        or permission.verified_at is None
        or permission.supervision_proof == "unverified"
    ):
        return _fail_closed(QUALIFICATION_DENIED, REASON_UNVERIFIED_ENROLLMENT)

    if permission.enrollment_mode == policy.ENROLLMENT_SUPERVISED:
        if (
            permission.supervision_proven is not True
            or permission.supervision_proof not in policy.SUPERVISION_PROVEN_PROOFS
        ):
            return _fail_closed(QUALIFICATION_UNSUPPORTED, REASON_UNKNOWN_SUPERVISION)
        if not permission.enrollment_id:
            return _fail_closed(QUALIFICATION_DENIED, REASON_MISSING_ENROLLMENT_ID)
        supervised_allowed = True
        allowed_tiers = {
            policy.TIER_SUPERVISED_ONLY,
            policy.TIER_DEVICE_ENROLLED,
            policy.TIER_BYOD_PERMITTED,
        }
    elif permission.enrollment_mode == policy.ENROLLMENT_DEVICE_UNSUPERVISED:
        if permission.supervision_proven is True:
            return _fail_closed(QUALIFICATION_DENIED, REASON_SUPERVISION_CONTRADICTION)
        if not permission.enrollment_id:
            return _fail_closed(QUALIFICATION_DENIED, REASON_MISSING_ENROLLMENT_ID)
        supervised_allowed = False
        allowed_tiers = {policy.TIER_DEVICE_ENROLLED, policy.TIER_BYOD_PERMITTED}
    else:  # ENROLLMENT_BYOD
        if permission.supervision_proven is True:
            return _fail_closed(QUALIFICATION_DENIED, REASON_SUPERVISION_CONTRADICTION)
        if not permission.enrollment_id:
            return _fail_closed(QUALIFICATION_DENIED, REASON_MISSING_ENROLLMENT_ID)
        if (
            query.command == "InstalledApplicationList"
            and query.managed_apps_only is not True
        ):
            return _fail_closed(QUALIFICATION_DENIED, REASON_MANAGED_APPS_ONLY)
        supervised_allowed = False
        allowed_tiers = {policy.TIER_BYOD_PERMITTED}

    selected: list[str] = []
    excluded_supervised: list[str] = []
    withheld_device: list[str] = []
    unsupported_os: dict[str, str] = {}

    for cap in policy.FIELD_CAPABILITIES:
        if cap.command != query.command:
            continue
        if query.platform not in cap.min_os_versions:
            unsupported_os[cap.field_name] = "unsupported_on_os"
            continue
        if query_os < cap.min_os_versions[query.platform]:
            unsupported_os[cap.field_name] = "os_version_below_field_minimum"
            continue
        if cap.enrollment_tier in allowed_tiers:
            selected.append(cap.field_name)
        elif cap.enrollment_tier == policy.TIER_SUPERVISED_ONLY:
            excluded_supervised.append(cap.field_name)
        else:
            withheld_device.append(cap.field_name)

    return QualifiedCapabilitySet(
        disposition=QUALIFICATION_AUTHORIZED,
        supervised_fields_allowed=supervised_allowed,
        selected_fields=tuple(sorted(selected)),
        excluded_supervised_fields=tuple(sorted(excluded_supervised)),
        withheld_device_fields=tuple(sorted(withheld_device)),
        unsupported_for_os_fields={
            k: unsupported_os[k] for k in sorted(unsupported_os)
        },
        reasons=(),
    )


def _sanitize(value: Any, limit: int = policy.MAX_ERROR_DESCRIPTION) -> str:
    return " ".join(str(value).split())[:limit]


def _parse_error_chain(chain: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(chain, list):
        return ()
    errors: list[dict[str, Any]] = []
    for item in chain:
        if not isinstance(item, Mapping):
            continue
        code = item.get("ErrorCode")
        errors.append(
            {
                "error_code": code
                if isinstance(code, (int, str)) and not isinstance(code, bool)
                else None,
                "error_domain": _sanitize(item.get("ErrorDomain", "")),
                "description": _sanitize(
                    item.get("USEnglishDescription")
                    or item.get("LocalizedDescription")
                    or ""
                ),
            }
        )
    return tuple(errors)


def _source_record_id(
    permission: PermissionRecord, query: QueryContext, response: Any
) -> str:
    material = {
        "permission_record_id": permission.permission_record_id,
        "permission_state": permission.permission_state,
        "enrollment_mode": permission.enrollment_mode,
        "query": query.to_dict(),
        "response": response,
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"apple-supervised:{query.command}:{digest}"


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


def _collect_payload_key_names(command: str, response: Any) -> set[str]:
    """Collect raw payload key names for redaction accounting when failing closed."""
    if not isinstance(response, Mapping):
        return set()
    names: set[str] = set()
    if command == "DeviceInformation":
        qr = response.get("QueryResponses")
        if isinstance(qr, Mapping):
            names.update(str(k) for k in qr)
    elif command == "InstalledApplicationList":
        apps = response.get("InstalledApplicationList")
        if isinstance(apps, list):
            for app in apps:
                if isinstance(app, Mapping):
                    names.update(str(k) for k in app)
    elif command == "SecurityInfo":
        sec = response.get("SecurityInfo")
        if isinstance(sec, Mapping):
            names.update(str(k) for k in sec)
    return names


def _build_record(
    permission: PermissionRecord,
    query: QueryContext,
    qualification: QualifiedCapabilitySet,
    response: Any,
    *,
    status: str,
    partial_reasons: tuple[str, ...] = (),
    device_information: Mapping[str, Any] | None = None,
    installed_applications: tuple[Mapping[str, Any], ...] = (),
    security_info: Mapping[str, Any] | None = None,
    errors: tuple[Mapping[str, Any], ...] = (),
    retained_payload_fields: set[str] | None = None,
    redacted_fields: set[str] | None = None,
) -> SupervisedEvaluationRecord:
    if status not in STATUSES:
        raise SupervisedContractError(f"unknown status {status!r}")
    enrollment_ids = (
        {
            key: response[key]
            for key in sorted(response)
            if key in policy.ENVELOPE_USER_DATA_FIELDS
        }
        if isinstance(response, Mapping)
        and status not in {STATUS_UNSUPPORTED, STATUS_DENIED}
        and permission.enrollment_mode != policy.ENROLLMENT_UNMANAGED
        else {}
    )
    if (
        permission.enrollment_mode == policy.ENROLLMENT_BYOD
        and "UDID" in enrollment_ids
    ):
        del enrollment_ids["UDID"]
        redacted_fields = set(redacted_fields or ()) | {"UDID"}

    provisional = {
        "permission_record": {"permission_record_id": permission.permission_record_id},
        "query_context": {"tenant_id": query.tenant_id, "device_id": query.device_id},
        "device_information": dict(device_information or {}),
        "installed_applications": [dict(app) for app in installed_applications],
        "security_info": dict(security_info or {}),
        "enrollment_identifiers": enrollment_ids,
    }
    return SupervisedEvaluationRecord(
        source_record_id=_source_record_id(permission, query, response),
        permission=permission,
        query=query,
        qualification=qualification,
        status=status,
        partial_reasons=tuple(partial_reasons),
        device_information=dict(device_information or {}),
        installed_applications=installed_applications,
        security_info=dict(security_info or {}),
        enrollment_identifiers=enrollment_ids,
        errors=errors,
        retained_payload_fields=tuple(sorted(retained_payload_fields or ())),
        redacted_fields=tuple(sorted(redacted_fields or ())),
        user_data_fields=tuple(sorted(_user_data_paths(provisional))),
    )


def evaluate_supervised_response(
    permission: PermissionRecord,
    query: QueryContext,
    response: Any,
) -> SupervisedEvaluationRecord:
    """Evaluate a recorded Apple MDM response under permission + exact query/OS rules."""
    qualification = qualify_capabilities(permission, query)
    if qualification.disposition != QUALIFICATION_AUTHORIZED:
        status = (
            STATUS_DENIED
            if qualification.disposition == QUALIFICATION_DENIED
            else STATUS_UNSUPPORTED
        )
        redacted = _collect_payload_key_names(query.command, response)
        return _build_record(
            permission,
            query,
            qualification,
            response,
            status=status,
            partial_reasons=qualification.reasons,
            redacted_fields=redacted,
        )

    if not isinstance(response, Mapping):
        return _build_record(
            permission,
            query,
            qualification,
            response,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_RESPONSE_NOT_OBJECT,),
        )

    resp_status = response.get("Status")
    if resp_status not in policy.RESPONSE_STATUSES:
        return _build_record(
            permission,
            query,
            qualification,
            response,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_UNKNOWN_STATUS,),
        )
    if resp_status == "Error":
        errors = _parse_error_chain(response.get("ErrorChain"))
        reason = REASON_ERROR_CHAIN if errors else REASON_ERROR_STATUS
        return _build_record(
            permission,
            query,
            qualification,
            response,
            status=STATUS_DENIED,
            partial_reasons=(reason,),
            errors=errors,
        )
    if resp_status == "NotNow":
        return _build_record(
            permission,
            query,
            qualification,
            response,
            status=STATUS_DEFERRED,
            partial_reasons=(REASON_NOT_NOW,),
        )
    if resp_status == "Idle":
        return _build_record(
            permission,
            query,
            qualification,
            response,
            status=STATUS_PARTIAL,
            partial_reasons=(REASON_IDLE,),
        )
    if resp_status == "CommandFormatError":
        return _build_record(
            permission,
            query,
            qualification,
            response,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_COMMAND_FORMAT,),
        )

    allowed = set(qualification.selected_fields)
    supervised_set = policy.SUPERVISED_ONLY_FIELDS_BY_COMMAND[query.command]
    reasons: list[str] = []
    redacted: set[str] = set()
    retained_names: set[str] = set()
    device_information: Mapping[str, Any] = {}
    installed_applications: tuple[Mapping[str, Any], ...] = ()
    security_info: Mapping[str, Any] = {}

    if query.command == "DeviceInformation":
        qr = response.get("QueryResponses")
        if not isinstance(qr, Mapping):
            return _build_record(
                permission,
                query,
                qualification,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_QUERY_RESPONSES,),
            )

        # Fail closed on supervision contradiction in QueryResponses.
        if permission.enrollment_mode == policy.ENROLLMENT_SUPERVISED:
            if ("IsSupervised" in allowed or "IsSupervised" in qr) and qr.get(
                "IsSupervised"
            ) is not True:
                failed_qual = replace(
                    qualification,
                    disposition=QUALIFICATION_DENIED,
                    supervised_fields_allowed=False,
                    selected_fields=(),
                    reasons=(REASON_SUPERVISION_CONTRADICTION,),
                )
                return _build_record(
                    permission,
                    query,
                    failed_qual,
                    response,
                    status=STATUS_DENIED,
                    partial_reasons=(REASON_SUPERVISION_CONTRADICTION,),
                    redacted_fields={str(k) for k in qr},
                )
        elif qr.get("IsSupervised") is True:
            # Payload claims IsSupervised=true while authoritative permission is not
            # proven supervised: fail closed on supervision rather than trusting payload.
            failed_qual = replace(
                qualification,
                disposition=QUALIFICATION_DENIED,
                supervised_fields_allowed=False,
                selected_fields=(),
                reasons=(REASON_SUPERVISION_CONTRADICTION,),
            )
            return _build_record(
                permission,
                query,
                failed_qual,
                response,
                status=STATUS_DENIED,
                partial_reasons=(REASON_SUPERVISION_CONTRADICTION,),
                redacted_fields={str(k) for k in qr},
            )

        retained = {k: qr[k] for k in sorted(qr) if k in allowed}
        dropped = {str(k) for k in qr if k not in allowed}
        redacted |= dropped
        retained_names |= set(retained)

        if permission.enrollment_mode == policy.ENROLLMENT_BYOD:
            reasons.append(REASON_HARDWARE_WITHHELD)
            leaked_hw = dropped & set(qualification.withheld_device_fields)
            if leaked_hw:
                reasons.append(REASON_UNEXPECTED_HARDWARE)
            if "EnrollmentID" not in response:
                reasons.append(REASON_MISSING_ENROLLMENT_ID)

        if dropped & supervised_set:
            reasons.append(REASON_UNEXPECTED_SUPERVISED_FIELDS)

        if (
            permission.enrollment_mode
            in {policy.ENROLLMENT_SUPERVISED, policy.ENROLLMENT_DEVICE_UNSUPERVISED}
            and "UDID" not in response
        ):
            reasons.append(REASON_MISSING_UDID)

        device_information = retained

    elif query.command == "InstalledApplicationList":
        apps = response.get("InstalledApplicationList")
        if not isinstance(apps, list):
            return _build_record(
                permission,
                query,
                qualification,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_APP_LIST,),
            )
        if len(apps) > policy.MAX_APPLICATIONS:
            apps = apps[: policy.MAX_APPLICATIONS]
            reasons.append(REASON_APPLICATION_LIMIT)
        parsed_apps: list[dict[str, Any]] = []
        for idx, app in enumerate(apps):
            if not isinstance(app, Mapping):
                return _build_record(
                    permission,
                    query,
                    qualification,
                    response,
                    status=STATUS_MALFORMED,
                    partial_reasons=(f"{REASON_APPLICATION_ITEM}[{idx}]",),
                )
            retained = {k: app[k] for k in sorted(app) if k in allowed}
            dropped = {str(k) for k in app if k not in allowed}
            redacted |= dropped
            retained_names |= set(retained)
            if dropped & supervised_set:
                if REASON_UNEXPECTED_SUPERVISED_FIELDS not in reasons:
                    reasons.append(REASON_UNEXPECTED_SUPERVISED_FIELDS)
            parsed_apps.append(retained)
        installed_applications = tuple(parsed_apps)

    else:  # SecurityInfo
        sec = response.get("SecurityInfo")
        if not isinstance(sec, Mapping):
            return _build_record(
                permission,
                query,
                qualification,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_SECURITY_INFO,),
            )
        retained = {k: sec[k] for k in sorted(sec) if k in allowed}
        dropped = {str(k) for k in sec if k not in allowed}
        redacted |= dropped
        retained_names |= set(retained)
        if dropped & supervised_set:
            reasons.append(REASON_UNEXPECTED_SUPERVISED_FIELDS)
        security_info = retained

    status_value = STATUS_PARTIAL if reasons else STATUS_COMPLETE
    return _build_record(
        permission,
        query,
        qualification,
        response,
        status=status_value,
        partial_reasons=tuple(reasons),
        device_information=device_information,
        installed_applications=installed_applications,
        security_info=security_info,
        retained_payload_fields=retained_names,
        redacted_fields=redacted,
    )


def catalog_projection(record: SupervisedEvaluationRecord) -> dict[str, Any]:
    """Return ONLY catalog-safe product identity; raise if unit data would leak."""
    if not isinstance(record, SupervisedEvaluationRecord):
        raise SupervisedContractError("record must be a SupervisedEvaluationRecord")
    hardware = {
        k: record.device_information[k]
        for k in ("ModelName", "Model", "ModelNumber", "ProductName", "IsAppleSilicon")
        if k in record.device_information
    }
    operating_system = {
        k: record.device_information[k]
        for k in (
            "OSVersion",
            "BuildVersion",
            "SupplementalBuildVersion",
            "SupplementalOSVersionExtra",
        )
        if k in record.device_information
    }
    applications = [
        {
            k: app[k]
            for k in ("Identifier", "Name", "Version", "ShortVersion", "Source")
            if k in app
        }
        for app in record.installed_applications
    ]
    projection = {
        "hardware_catalog": hardware,
        "software_catalog": {
            "operating_system": operating_system,
            "applications": applications,
        },
    }
    for path in _user_data_paths(projection):
        raise SupervisedContractError(
            f"catalog projection would carry user_data field {path!r}"
        )
    return projection


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic supervised capability fixture."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise SupervisedContractError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SupervisedContractError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(doc)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate synthetic fixture schema, metadata pins, and required test categories."""
    if not isinstance(document, Mapping):
        raise SupervisedContractError("fixture must be an object")
    keys = set(document)
    if keys - FIXTURE_FIELDS:
        raise SupervisedContractError(
            f"unknown fixture fields: {sorted(keys - FIXTURE_FIELDS)}"
        )
    if FIXTURE_FIELDS - keys:
        raise SupervisedContractError(
            f"missing fixture fields: {sorted(FIXTURE_FIELDS - keys)}"
        )
    if document["synthetic"] is not True:
        raise SupervisedContractError("fixture must be labeled synthetic")
    if (
        not isinstance(document["description"], str)
        or not document["description"].strip()
    ):
        raise SupervisedContractError("description must be a non-empty string")

    meta = document["apple_supervised"]
    if not isinstance(meta, Mapping) or set(meta) != APPLE_SUPERVISED_META_FIELDS:
        raise SupervisedContractError(
            f"apple_supervised must have exactly {sorted(APPLE_SUPERVISED_META_FIELDS)}"
        )
    if meta["documentation_root"] != policy.APPLE_MDM_DOCUMENTATION_ROOT:
        raise SupervisedContractError(
            "apple_supervised.documentation_root does not match the pin"
        )
    if meta["supervision_guide"] != policy.SUPERVISION_DEPLOYMENT_GUIDE:
        raise SupervisedContractError(
            "apple_supervised.supervision_guide does not match the pin"
        )
    if meta["read_at"] != policy.DOCUMENTATION_READ_AT:
        raise SupervisedContractError("apple_supervised.read_at does not match the pin")
    if list(meta["project_platforms"]) != sorted(policy.PROJECT_PLATFORMS):
        raise SupervisedContractError(
            "apple_supervised.project_platforms does not match the policy"
        )
    if meta["platform_matrix_status"] != policy.PLATFORM_MATRIX_STATUS:
        raise SupervisedContractError(
            "apple_supervised.platform_matrix_status does not match the policy"
        )

    base_perm = document["base_permission"]
    base_query = document["base_query"]
    if not isinstance(base_perm, Mapping) or not isinstance(base_query, Mapping):
        raise SupervisedContractError("base_permission and base_query must be objects")
    PermissionRecord(**base_perm)
    QueryContext(**base_query)

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise SupervisedContractError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for idx, raw in enumerate(cases):
        where = f"cases[{idx}]"
        if not isinstance(raw, Mapping):
            raise SupervisedContractError(f"{where} must be an object")
        ckeys = set(raw)
        if CASE_FIELDS - ckeys:
            raise SupervisedContractError(
                f"{where} missing fields: {sorted(CASE_FIELDS - ckeys)}"
            )
        if ckeys - CASE_FIELDS - CASE_OPTIONAL_FIELDS:
            raise SupervisedContractError(
                f"{where} has unknown fields: "
                f"{sorted(ckeys - CASE_FIELDS - CASE_OPTIONAL_FIELDS)}"
            )
        case_id = raw["id"]
        if not isinstance(case_id, str) or not _CASE_ID_RE.fullmatch(case_id):
            raise SupervisedContractError(f"{where}.id must be kebab-case")
        if case_id in seen_ids:
            raise SupervisedContractError(f"{where}.id is duplicated")
        seen_ids.add(case_id)
        if not isinstance(raw["permission"], Mapping) or not isinstance(
            raw["query"], Mapping
        ):
            raise SupervisedContractError(
                f"{where}.permission and {where}.query must be objects"
            )
        merged_perm = {**base_perm, **raw["permission"]}
        merged_query = {**base_query, **raw["query"]}
        PermissionRecord(**merged_perm)
        QueryContext(**merged_query)

        expected = raw["expected"]
        if not isinstance(expected, Mapping) or set(expected) != EXPECTED_FIELDS:
            raise SupervisedContractError(
                f"{where}.expected must have exactly {sorted(EXPECTED_FIELDS)}"
            )
        if expected["status"] not in STATUSES:
            raise SupervisedContractError(f"{where}.expected.status is unknown")
        if not isinstance(expected["supervised_fields_allowed"], bool):
            raise SupervisedContractError(
                f"{where}.expected.supervised_fields_allowed must be boolean"
            )
        for name in (
            "selected_fields",
            "excluded_supervised_fields",
            "partial_reasons",
            "retained_payload_fields",
            "redacted_fields",
            "user_data_fields",
        ):
            if not isinstance(expected[name], list) or not all(
                isinstance(v, str) for v in expected[name]
            ):
                raise SupervisedContractError(
                    f"{where}.expected.{name} must be a list of strings"
                )
        if not isinstance(expected["unsupported_for_os_fields"], Mapping):
            raise SupervisedContractError(
                f"{where}.expected.unsupported_for_os_fields must be an object"
            )

        ctags = raw["tags"]
        if not isinstance(ctags, list) or not all(
            isinstance(t, str) and t in TAGS for t in ctags
        ):
            raise SupervisedContractError(f"{where}.tags are invalid")
        seen_tags.update(ctags)

    if REQUIRED_TAGS - seen_tags:
        raise SupervisedContractError(
            f"missing required replay categories: {sorted(REQUIRED_TAGS - seen_tags)}"
        )
    return dict(document)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture replay cases as Markdown."""
    base_perm = fixture["base_permission"]
    base_query = fixture["base_query"]
    lines = [
        "| case | command | platform | os_version | enrollment | state | supervised_allowed | status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        perm = {**base_perm, **case["permission"]}
        query = {**base_query, **case["query"]}
        exp = case["expected"]
        lines.append(
            f"| `{case['id']}` | {query['command']} | {query['platform']} | "
            f"{query['os_version']} | {perm['enrollment_mode']} | {perm['permission_state']} | "
            f"{str(exp['supervised_fields_allowed']).lower()} | {exp['status']} |"
        )
    return "\n".join(lines)
