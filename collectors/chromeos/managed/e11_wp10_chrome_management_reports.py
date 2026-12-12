"""Consume approved read-only Chrome Management API v1 reports (stdlib only).

Offline contract consumer for ChromeOS / Chrome Enterprise Core management
reports pinned to ``chromemanagement.googleapis.com/v1``
(``customers.reports``). Never performs network I/O, never contacts a Google
endpoint, and never issues device-control or policy-write commands.

Architectural invariants:
- Device, app, and managed browser records are modeled and emitted separately
  (``device_records``, ``app_records``, ``managed_browser_records``).
- Unmanaged ChromeOS and missing read-only OAuth scopes fail closed as
  ``status="unknown"`` with zero fabricated inventory.
- Unsupported reports and device-control/write operations fail closed as
  ``status="unsupported"``.
- Unit-specific identifiers, PII, credentials, and unretained payload keys are
  stripped from output values (recorded by key name in ``redacted_fields``) or
  confined strictly to ``user_data`` and excluded from ``catalog_projection``.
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
import uuid


def _load_policy():
    name = "e11_wp10_chrome_management_policy"
    existing = sys.modules.get(name)
    policy_path = Path(__file__).with_name(f"{name}.py")
    if existing is not None and getattr(existing, "__file__", None) == str(policy_path):
        return existing
    spec = importlib.util.spec_from_file_location(name, policy_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {policy_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_policy()

SCHEMA_VERSION = "1.0.0"
SOURCE = "chrome_management_reports"
DEFAULT_COLLECTOR_VERSION = "chromeos-managed-reports-1.0.0"

STATUS_COMPLETE = "complete"
STATUS_PARTIAL = "partial"
STATUS_UNKNOWN = "unknown"
STATUS_UNSUPPORTED = "unsupported"
STATUS_DENIED = "denied"
STATUS_MALFORMED = "malformed"
STATUSES = frozenset(
    {
        STATUS_COMPLETE,
        STATUS_PARTIAL,
        STATUS_UNKNOWN,
        STATUS_UNSUPPORTED,
        STATUS_DENIED,
        STATUS_MALFORMED,
    }
)

REASON_DEVICE_CONTROL = "device_control_or_write_disallowed"
REASON_UNSUPPORTED_REPORT = "unsupported_report"
REASON_UNMANAGED_CHROMEOS = "unmanaged_chromeos"
REASON_UNKNOWN_ENROLLMENT = "unknown_enrollment_state"
REASON_MISSING_SCOPE = "missing_required_scope"
REASON_API_PERMISSION_DENIED = "api_permission_denied"
REASON_API_ERROR = "api_error"
REASON_RESPONSE_NOT_OBJECT = "response_not_an_object"
REASON_MISSING_REPORT_PAYLOAD = "missing_report_payload"
REASON_INVALID_REPORT_ITEM = "invalid_report_item"
REASON_INVALID_PAGINATION = "invalid_pagination_metadata"
REASON_PAGINATION_CYCLE = "pagination_cycle_detected"
REASON_PAGINATION_MISMATCH = "pagination_token_mismatch"
REASON_TRUNCATED_PAGINATION = "truncated_pagination_pages"
REASON_MISSING_APP_ID = "missing_app_id"

REQUIRED_TAGS = frozenset(
    {
        "device",
        "app",
        "managed_browser",
        "unmanaged",
        "missing_scope",
        "unsupported",
        "pagination",
        "redacted",
    }
)
TAGS = frozenset(
    set(REQUIRED_TAGS)
    | {
        "allowed",
        "malformed",
        "denied",
        "partial",
        "empty",
        "device_control",
    }
)

FIXTURE_FIELDS = frozenset(
    {"synthetic", "description", "chrome_management", "base_scope", "cases"}
)
META_FIELDS = frozenset(
    {
        "documentation_root",
        "reports_reference",
        "api_service",
        "api_version",
        "read_at",
        "required_scope",
        "platform_matrix_platform",
        "platform_matrix_status",
    }
)
CASE_FIELDS = frozenset({"id", "report_type", "scope", "response", "expected", "tags"})
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset(
    {
        "status",
        "management_state",
        "partial_reasons",
        "missing_scopes",
        "device_records",
        "app_records",
        "managed_browser_records",
        "redacted_fields",
        "user_data_fields",
    }
)

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_CASE_ID = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_INT64_STR = re.compile(r"^-?\d+$")
_OBSERVATION_NS = uuid.UUID("7b8e31d4-2240-4d5e-9a4a-e11100000781")


class ChromeManagementContractError(ValueError):
    """Raised when a query scope, response, or fixture violates the contract."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_count(value: Any) -> int | None:
    if _is_int(value):
        return value if value >= 0 else None
    if isinstance(value, str) and _INT64_STR.fullmatch(value.strip()):
        parsed = int(value.strip())
        return parsed if parsed >= 0 else None
    return None


def _sanitize_text(value: Any, limit: int = policy.MAX_ERROR_DESCRIPTION) -> str:
    return " ".join(str(value).split())[:limit]


@dataclass(frozen=True)
class Pagination:
    """Opaque Chrome Management API page descriptor retained in query scope."""

    page_size: int
    page_token: str | None = None
    next_page_token: str | None = None
    total_size: int | None = None

    def __post_init__(self) -> None:
        if not _is_int(self.page_size) or not 1 <= self.page_size <= policy.MAX_ITEMS_PER_PAGE:
            raise ChromeManagementContractError(
                f"pagination.page_size must be an integer in 1..{policy.MAX_ITEMS_PER_PAGE}"
            )
        for attr in ("page_token", "next_page_token"):
            val = getattr(self, attr)
            if val is not None and (not isinstance(val, str) or not 0 < len(val) <= 256):
                raise ChromeManagementContractError(
                    f"pagination.{attr} must be null or a string of 1..256 chars"
                )
        if self.total_size is not None and (not _is_int(self.total_size) or self.total_size < 0):
            raise ChromeManagementContractError(
                "pagination.total_size must be null or an integer >= 0"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "page_size": self.page_size,
            "page_token": self.page_token,
            "next_page_token": self.next_page_token,
            "total_size": self.total_size,
        }


@dataclass(frozen=True)
class QueryScope:
    """Authoritative scope metadata retained on every parsed Chrome report."""

    tenant_id: str
    customer_id: str
    report_type: str
    enrollment_state: str
    granted_scopes: tuple[str, ...]
    queried_at: str
    device_id: str | None = None
    org_unit_id: str | None = None
    app_id: str | None = None
    pagination: Pagination | None = None
    collector_version: str = DEFAULT_COLLECTOR_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not _UUID.fullmatch(self.tenant_id):
            raise ChromeManagementContractError("tenant_id must be a lowercase UUID")
        if (
            not isinstance(self.customer_id, str)
            or not self.customer_id
            or any(ch.isspace() for ch in self.customer_id)
        ):
            raise ChromeManagementContractError(
                "customer_id must be a non-empty string without whitespace"
            )
        if not isinstance(self.report_type, str) or not self.report_type:
            raise ChromeManagementContractError("report_type must be a non-empty string")
        if self.enrollment_state not in policy.ENROLLMENT_STATES:
            raise ChromeManagementContractError(
                f"unsupported enrollment_state {self.enrollment_state!r}"
            )
        if isinstance(self.granted_scopes, list):
            object.__setattr__(self, "granted_scopes", tuple(self.granted_scopes))
        if not isinstance(self.granted_scopes, tuple) or not all(
            isinstance(s, str) and s.strip() for s in self.granted_scopes
        ):
            raise ChromeManagementContractError(
                "granted_scopes must be a sequence of non-empty scope strings"
            )
        if not isinstance(self.queried_at, str) or not _TIMESTAMP.fullmatch(self.queried_at):
            raise ChromeManagementContractError(
                "queried_at must be an ISO-8601 UTC timestamp ending in Z"
            )
        try:
            datetime.fromisoformat(self.queried_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ChromeManagementContractError("queried_at is not a valid timestamp") from exc
        if self.device_id is not None and (
            not isinstance(self.device_id, str) or not _UUID.fullmatch(self.device_id)
        ):
            raise ChromeManagementContractError(
                "device_id must be null or a lowercase UUID"
            )
        if self.org_unit_id is not None and (
            not isinstance(self.org_unit_id, str) or not self.org_unit_id.strip()
        ):
            raise ChromeManagementContractError(
                "org_unit_id must be null or a non-empty string"
            )
        if self.app_id is not None and (
            not isinstance(self.app_id, str) or not self.app_id.strip()
        ):
            raise ChromeManagementContractError(
                "app_id must be null or a non-empty string"
            )
        if self.pagination is not None and not isinstance(self.pagination, Pagination):
            raise ChromeManagementContractError("pagination must be null or a Pagination")
        if not isinstance(self.collector_version, str) or not self.collector_version.strip():
            raise ChromeManagementContractError("collector_version must be a non-empty string")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "customer_id": self.customer_id,
            "report_type": self.report_type,
            "enrollment_state": self.enrollment_state,
            "granted_scopes": list(self.granted_scopes),
            "queried_at": self.queried_at,
            "device_id": self.device_id,
            "org_unit_id": self.org_unit_id,
            "app_id": self.app_id,
            "pagination": self.pagination.to_dict() if self.pagination is not None else None,
            "collector_version": self.collector_version,
        }


@dataclass(frozen=True)
class DeviceRecord:
    """Separate record model for ChromeOS / fleet device report entries."""

    report_type: str
    management_state: str
    fields: Mapping[str, Any]
    hardware_category: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "record_kind": "device",
            "report_type": self.report_type,
            "management_state": self.management_state,
            "fields": dict(self.fields),
        }
        if self.hardware_category is not None:
            payload["hardware_category"] = self.hardware_category
        return payload


@dataclass(frozen=True)
class AppRecord:
    """Separate record model for Chrome Management app/extension entries."""

    report_type: str
    fields: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_kind": "app",
            "report_type": self.report_type,
            "fields": dict(self.fields),
        }


@dataclass(frozen=True)
class ManagedBrowserRecord:
    """Separate record model for managed Chrome browser / profile entries."""

    report_type: str
    profile_scoped: bool
    fields: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_kind": "managed_browser",
            "report_type": self.report_type,
            "profile_scoped": self.profile_scoped,
            "fields": dict(self.fields),
        }


@dataclass(frozen=True)
class ParsedChromeReport:
    """Result of consuming one approved Chrome Management report page."""

    scope: QueryScope
    status: str
    management_state: str
    partial_reasons: tuple[str, ...]
    missing_scopes: tuple[str, ...]
    device_records: tuple[DeviceRecord, ...]
    app_records: tuple[AppRecord, ...]
    managed_browser_records: tuple[ManagedBrowserRecord, ...]
    response_pagination: Mapping[str, Any] | None
    errors: tuple[Mapping[str, Any], ...]
    redacted_fields: tuple[str, ...]
    user_data_fields: tuple[str, ...]
    source_record_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": SOURCE,
            "api_service": policy.API_SERVICE,
            "api_version": policy.API_VERSION,
            "source_record_id": self.source_record_id,
            "collection": "user_data",
            "query_scope": self.scope.to_dict(),
            "status": self.status,
            "management_state": self.management_state,
            "partial_reasons": list(self.partial_reasons),
            "missing_scopes": list(self.missing_scopes),
            "device_records": [r.to_dict() for r in self.device_records],
            "app_records": [r.to_dict() for r in self.app_records],
            "managed_browser_records": [
                r.to_dict() for r in self.managed_browser_records
            ],
            "response_pagination": dict(self.response_pagination)
            if self.response_pagination is not None
            else None,
            "errors": [dict(e) for e in self.errors],
            "redacted_fields": list(self.redacted_fields),
            "user_data_fields": list(self.user_data_fields),
            "zero_device_control_commands": True,
            "passive_only": True,
            "platform_matrix_status": policy.PLATFORM_MATRIX_STATUS,
        }


def _retain(payload: Mapping[str, Any], allowed: frozenset[str]) -> tuple[dict[str, Any], set[str]]:
    retained: dict[str, Any] = {}
    dropped: set[str] = set()
    for key in sorted(payload):
        if key in policy.ALWAYS_REDACTED_FIELDS or key not in allowed:
            dropped.add(str(key))
        else:
            retained[key] = payload[key]
    return retained, dropped


def _scan_redacted_keys(value: Any, ignored_keys: frozenset[str] = frozenset()) -> set[str]:
    found: set[str] = set()
    if isinstance(value, Mapping):
        for key, child in value.items():
            key_str = str(key)
            if key_str in policy.ALWAYS_REDACTED_FIELDS and key_str not in ignored_keys:
                found.add(key_str)
            found.update(_scan_redacted_keys(child))
    elif isinstance(value, (list, tuple)):
        for child in value:
            found.update(_scan_redacted_keys(child))
    return found


def _source_record_id(scope: QueryScope, response: Any) -> str:
    canonical = json.dumps(
        {"scope": scope.to_dict(), "response": response},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"chrome-mgmt:{scope.report_type}:{digest}"


def _user_data_paths(value: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, (Mapping, list, tuple)):
                paths.extend(_user_data_paths(item, path))
            elif item is not None and policy.catalog_admission(path) == "user_data_only":
                paths.append(path)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            paths.extend(_user_data_paths(item, f"{prefix}[{index}]"))
    return paths


def _build_report(
    scope: QueryScope,
    response: Any,
    *,
    status: str,
    management_state: str,
    partial_reasons: tuple[str, ...] = (),
    missing_scopes: tuple[str, ...] = (),
    device_records: tuple[DeviceRecord, ...] = (),
    app_records: tuple[AppRecord, ...] = (),
    managed_browser_records: tuple[ManagedBrowserRecord, ...] = (),
    response_pagination: Mapping[str, Any] | None = None,
    errors: tuple[Mapping[str, Any], ...] = (),
    redacted_fields: set[str] | None = None,
) -> ParsedChromeReport:
    if status not in STATUSES:
        raise ChromeManagementContractError(f"unknown status {status!r}")
    redacted = set(redacted_fields or ())
    if isinstance(response, Mapping):
        redacted.update(_scan_redacted_keys(response))

    provisional = {
        "query_scope": {
            "tenant_id": scope.tenant_id,
            "customer_id": scope.customer_id,
            "device_id": scope.device_id,
            "org_unit_id": scope.org_unit_id,
        },
        "device_records": [r.fields for r in device_records],
        "app_records": [r.fields for r in app_records],
        "managed_browser_records": [r.fields for r in managed_browser_records],
    }
    return ParsedChromeReport(
        scope=scope,
        status=status,
        management_state=management_state,
        partial_reasons=tuple(partial_reasons),
        missing_scopes=tuple(sorted(set(missing_scopes))),
        device_records=device_records,
        app_records=app_records,
        managed_browser_records=managed_browser_records,
        response_pagination=dict(response_pagination) if response_pagination is not None else None,
        errors=errors,
        redacted_fields=tuple(sorted(redacted)),
        user_data_fields=tuple(sorted(_user_data_paths(provisional))),
        source_record_id=_source_record_id(scope, response),
    )


def _parse_api_error(error_obj: Any) -> tuple[bool, tuple[dict[str, Any], ...]]:
    if not isinstance(error_obj, Mapping):
        return False, ({"code": None, "status": "INVALID_ERROR", "message": "malformed error object"},)
    code = error_obj.get("code")
    status_str = _sanitize_text(error_obj.get("status", ""))
    message = _sanitize_text(error_obj.get("message", ""))
    details = error_obj.get("errors")
    reasons: list[str] = []
    if isinstance(details, list):
        for item in details:
            if isinstance(item, Mapping) and isinstance(item.get("reason"), str):
                reasons.append(item["reason"])
    is_scope_or_perm = (
        code == 403
        or status_str == "PERMISSION_DENIED"
        or "insufficientPermissions" in reasons
        or "ACCESS_TOKEN_SCOPE_INSUFFICIENT" in reasons
    )
    return is_scope_or_perm, (
        {
            "code": code if _is_int(code) else None,
            "status": status_str,
            "message": message,
        },
    )


def _parse_response_pagination(
    response: Mapping[str, Any], scope: QueryScope
) -> tuple[dict[str, Any] | None, str | None]:
    has_next = "nextPageToken" in response
    has_total = "totalSize" in response
    if not has_next and not has_total:
        return None, None
    next_token = response.get("nextPageToken")
    if next_token is not None and (not isinstance(next_token, str) or not next_token.strip()):
        return None, REASON_INVALID_PAGINATION
    if (
        next_token is not None
        and scope.pagination is not None
        and scope.pagination.page_token is not None
        and next_token == scope.pagination.page_token
    ):
        return None, REASON_PAGINATION_CYCLE
    total_size = response.get("totalSize")
    if has_total and total_size is not None:
        normalized_total = _normalize_count(total_size)
        if normalized_total is None:
            return None, REASON_INVALID_PAGINATION
        total_size = normalized_total
    return {"next_page_token": next_token, "total_size": total_size}, None


def _parse_hardware_fleet(
    response: Mapping[str, Any], scope: QueryScope, redacted: set[str]
) -> tuple[tuple[DeviceRecord, ...], str | None]:
    buckets = (
        ("modelReports", "model"),
        ("cpuReports", "cpu"),
        ("storageReports", "storage"),
        ("memoryReports", "memory"),
    )
    if not any(key in response for key, _ in buckets):
        return (), REASON_MISSING_REPORT_PAYLOAD
    records: list[DeviceRecord] = []
    for key, category in buckets:
        if key not in response:
            continue
        items = response[key]
        if not isinstance(items, list):
            return (), REASON_INVALID_REPORT_ITEM
        for item in items:
            if not isinstance(item, Mapping):
                return (), REASON_INVALID_REPORT_ITEM
            retained, dropped = _retain(item, policy.DEVICE_FLEET_ITEM_RETAINED)
            redacted.update(dropped)
            count_val = _normalize_count(retained.get("count"))
            if count_val is None or not isinstance(retained.get("report"), str):
                return (), REASON_INVALID_REPORT_ITEM
            retained["count"] = count_val
            records.append(
                DeviceRecord(
                    report_type=scope.report_type,
                    management_state=policy.MANAGEMENT_MANAGED,
                    hardware_category=category,
                    fields=retained,
                )
            )
    return tuple(records), None


def _parse_attention_counts(
    response: Mapping[str, Any],
    allowed: frozenset[str],
    redacted: set[str],
) -> tuple[dict[str, int], str | None]:
    retained, dropped = _retain(response, allowed)
    redacted.update(dropped)
    if not retained:
        return {}, REASON_MISSING_REPORT_PAYLOAD
    parsed: dict[str, int] = {}
    for key, val in retained.items():
        count_val = _normalize_count(val)
        if count_val is None:
            return {}, REASON_INVALID_REPORT_ITEM
        parsed[key] = count_val
    return parsed, None


def _parse_aue_reports(
    response: Mapping[str, Any], scope: QueryScope, redacted: set[str]
) -> tuple[tuple[DeviceRecord, ...], str | None]:
    items = response.get("deviceAueCountReports")
    if not isinstance(items, list):
        return (), REASON_MISSING_REPORT_PAYLOAD
    records: list[DeviceRecord] = []
    for item in items:
        if not isinstance(item, Mapping):
            return (), REASON_INVALID_REPORT_ITEM
        retained, dropped = _retain(item, policy.DEVICE_AUE_ITEM_RETAINED)
        redacted.update(dropped)
        if "count" in retained:
            count_val = _normalize_count(retained["count"])
            if count_val is None:
                return (), REASON_INVALID_REPORT_ITEM
            retained["count"] = count_val
        records.append(
            DeviceRecord(
                report_type=scope.report_type,
                management_state=policy.MANAGEMENT_MANAGED,
                fields=retained,
            )
        )
    return tuple(records), None


def _parse_installed_apps(
    response: Mapping[str, Any], scope: QueryScope, redacted: set[str]
) -> tuple[tuple[AppRecord, ...], str | None]:
    items = response.get("installedApps")
    if not isinstance(items, list):
        return (), REASON_MISSING_REPORT_PAYLOAD
    records: list[AppRecord] = []
    for item in items:
        if not isinstance(item, Mapping):
            return (), REASON_INVALID_REPORT_ITEM
        retained, dropped = _retain(item, policy.APP_ITEM_RETAINED)
        redacted.update(dropped)
        if not isinstance(retained.get("appId"), str) or not retained["appId"].strip():
            return (), REASON_INVALID_REPORT_ITEM
        for count_key in ("browserDeviceCount", "osUserCount", "profileCount"):
            if count_key in retained:
                count_val = _normalize_count(retained[count_key])
                if count_val is None:
                    return (), REASON_INVALID_REPORT_ITEM
                retained[count_key] = count_val
        records.append(AppRecord(report_type=scope.report_type, fields=retained))
    return tuple(records), None


def _parse_installed_app_devices(
    response: Mapping[str, Any], scope: QueryScope, redacted: set[str]
) -> tuple[
    tuple[DeviceRecord, ...],
    tuple[AppRecord, ...],
    tuple[ManagedBrowserRecord, ...],
    str | None,
]:
    items = response.get("devices")
    if not isinstance(items, list):
        return (), (), (), REASON_MISSING_REPORT_PAYLOAD
    app_id = scope.app_id or response.get("appId")
    if items and (not isinstance(app_id, str) or not app_id.strip()):
        return (), (), (), REASON_MISSING_APP_ID

    device_records: list[DeviceRecord] = []
    app_records: list[AppRecord] = []
    browser_records: list[ManagedBrowserRecord] = []

    for item in items:
        if not isinstance(item, Mapping):
            return (), (), (), REASON_INVALID_REPORT_ITEM
        retained, dropped = _retain(item, policy.APP_DEVICE_ITEM_RETAINED)
        redacted.update(dropped)
        device_fields = {
            k: retained[k]
            for k in ("deviceId", "machine", "orgUnitId", "osVersion", "lastActiveDate")
            if k in retained
        }
        if not device_fields:
            return (), (), (), REASON_INVALID_REPORT_ITEM
        device_records.append(
            DeviceRecord(
                report_type=scope.report_type,
                management_state=policy.MANAGEMENT_MANAGED,
                fields=device_fields,
            )
        )
        if "browserVersion" in retained:
            browser_fields = {
                k: retained[k]
                for k in ("browserVersion", "deviceId", "machine", "orgUnitId")
                if k in retained
            }
            browser_records.append(
                ManagedBrowserRecord(
                    report_type=scope.report_type,
                    profile_scoped=False,
                    fields=browser_fields,
                )
            )
        app_link: dict[str, Any] = {"appId": app_id}
        if "deviceId" in retained:
            app_link["installed_on_device_id"] = retained["deviceId"]
        if "orgUnitId" in retained:
            app_link["orgUnitId"] = retained["orgUnitId"]
        app_records.append(AppRecord(report_type=scope.report_type, fields=app_link))

    return tuple(device_records), tuple(app_records), tuple(browser_records), None


def _parse_browser_versions(
    response: Mapping[str, Any], scope: QueryScope, redacted: set[str]
) -> tuple[tuple[ManagedBrowserRecord, ...], str | None]:
    profile_scoped = scope.report_type == "countChromeProfileVersions"
    # API v1 names the list profileBrowserVersions for countChromeProfileVersions
    # and browserVersions for countChromeVersions.
    items = response.get("profileBrowserVersions" if profile_scoped else "browserVersions")
    if not isinstance(items, list):
        return (), REASON_MISSING_REPORT_PAYLOAD
    records: list[ManagedBrowserRecord] = []
    for item in items:
        if not isinstance(item, Mapping):
            return (), REASON_INVALID_REPORT_ITEM
        retained, dropped = _retain(item, policy.BROWSER_VERSION_ITEM_RETAINED)
        redacted.update(dropped)
        if not isinstance(retained.get("version"), str) or not retained["version"].strip():
            return (), REASON_INVALID_REPORT_ITEM
        if "count" in retained:
            count_val = _normalize_count(retained["count"])
            if count_val is None:
                return (), REASON_INVALID_REPORT_ITEM
            retained["count"] = count_val
        records.append(
            ManagedBrowserRecord(
                report_type=scope.report_type,
                profile_scoped=profile_scoped,
                fields=retained,
            )
        )
    return tuple(records), None


def consume_report_page(response: Any, scope: QueryScope) -> ParsedChromeReport:
    """Consume one recorded Chrome Management report page under ``scope``."""
    if not isinstance(scope, QueryScope):
        raise ChromeManagementContractError("scope must be a QueryScope")

    classification = policy.classify_report(scope.report_type)
    if classification == "refused_control":
        return _build_report(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            management_state=scope.enrollment_state,
            partial_reasons=(REASON_DEVICE_CONTROL,),
        )
    if classification != "approved_readonly":
        return _build_report(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            management_state=scope.enrollment_state,
            partial_reasons=(REASON_UNSUPPORTED_REPORT,),
        )

    if scope.enrollment_state == policy.MANAGEMENT_UNMANAGED:
        return _build_report(
            scope,
            response,
            status=STATUS_UNKNOWN,
            management_state=policy.MANAGEMENT_UNMANAGED,
            partial_reasons=(REASON_UNMANAGED_CHROMEOS,),
        )
    if scope.enrollment_state == policy.MANAGEMENT_UNKNOWN:
        return _build_report(
            scope,
            response,
            status=STATUS_UNKNOWN,
            management_state=policy.MANAGEMENT_UNKNOWN,
            partial_reasons=(REASON_UNKNOWN_ENROLLMENT,),
        )

    required_scope = str(policy.APPROVED_REPORTS[scope.report_type]["required_scope"])
    if required_scope not in scope.granted_scopes:
        return _build_report(
            scope,
            response,
            status=STATUS_UNKNOWN,
            management_state=policy.MANAGEMENT_UNKNOWN,
            partial_reasons=(REASON_MISSING_SCOPE,),
            missing_scopes=(required_scope,),
        )

    if not isinstance(response, Mapping):
        return _build_report(
            scope,
            response,
            status=STATUS_MALFORMED,
            management_state=policy.MANAGEMENT_MANAGED,
            partial_reasons=(REASON_RESPONSE_NOT_OBJECT,),
        )

    if "error" in response:
        is_scope_err, errs = _parse_api_error(response["error"])
        if is_scope_err:
            return _build_report(
                scope,
                response,
                status=STATUS_UNKNOWN,
                management_state=policy.MANAGEMENT_UNKNOWN,
                partial_reasons=(REASON_MISSING_SCOPE, REASON_API_PERMISSION_DENIED),
                missing_scopes=(required_scope,),
                errors=errs,
            )
        return _build_report(
            scope,
            response,
            status=STATUS_DENIED,
            management_state=policy.MANAGEMENT_MANAGED,
            partial_reasons=(REASON_API_ERROR,),
            errors=errs,
        )

    response_pagination, page_err = _parse_response_pagination(response, scope)
    if page_err is not None:
        return _build_report(
            scope,
            response,
            status=STATUS_MALFORMED,
            management_state=policy.MANAGEMENT_MANAGED,
            partial_reasons=(page_err,),
        )

    redacted: set[str] = set()
    for top_key in response:
        if top_key in policy.ALWAYS_REDACTED_FIELDS:
            redacted.add(str(top_key))

    device_records: tuple[DeviceRecord, ...] = ()
    app_records: tuple[AppRecord, ...] = ()
    browser_records: tuple[ManagedBrowserRecord, ...] = ()
    err_reason: str | None = None

    rtype = scope.report_type
    if rtype == "countChromeHardwareFleetDevices":
        device_records, err_reason = _parse_hardware_fleet(response, scope, redacted)
    elif rtype == "countChromeDevicesThatNeedAttention":
        counts, err_reason = _parse_attention_counts(
            response, policy.DEVICE_ATTENTION_RETAINED, redacted
        )
        if err_reason is None:
            device_records = (
                DeviceRecord(
                    report_type=rtype,
                    management_state=policy.MANAGEMENT_MANAGED,
                    fields=counts,
                ),
            )
    elif rtype == "countChromeDevicesReachingAutoExpirationDate":
        device_records, err_reason = _parse_aue_reports(response, scope, redacted)
    elif rtype == "countInstalledApps":
        app_records, err_reason = _parse_installed_apps(response, scope, redacted)
    elif rtype == "findInstalledAppDevices":
        device_records, app_records, browser_records, err_reason = (
            _parse_installed_app_devices(response, scope, redacted)
        )
    elif rtype in ("countChromeVersions", "countChromeProfileVersions"):
        browser_records, err_reason = _parse_browser_versions(response, scope, redacted)
    elif rtype == "countChromeBrowsersNeedingAttention":
        counts, err_reason = _parse_attention_counts(
            response, policy.BROWSER_ATTENTION_RETAINED, redacted
        )
        if err_reason is None:
            browser_records = (
                ManagedBrowserRecord(
                    report_type=rtype,
                    profile_scoped=False,
                    fields=counts,
                ),
            )

    if err_reason is not None:
        return _build_report(
            scope,
            response,
            status=STATUS_MALFORMED,
            management_state=policy.MANAGEMENT_MANAGED,
            partial_reasons=(err_reason,),
            response_pagination=response_pagination,
            redacted_fields=redacted,
        )

    return _build_report(
        scope,
        response,
        status=STATUS_COMPLETE,
        management_state=policy.MANAGEMENT_MANAGED,
        device_records=device_records,
        app_records=app_records,
        managed_browser_records=browser_records,
        response_pagination=response_pagination,
        redacted_fields=redacted,
    )


def consume_report_pages(pages: Sequence[tuple[QueryScope, Any]]) -> dict[str, Any]:
    """Consume a sequence of paginated administrator export pages safely."""
    if not pages:
        raise ChromeManagementContractError("pages must be a non-empty sequence")

    parsed_pages: list[ParsedChromeReport] = []
    seen_next_tokens: set[str] = set()
    expected_token: str | None = None
    reasons: list[str] = []

    for index, (scope, response) in enumerate(pages):
        if index > 0:
            actual_token = scope.pagination.page_token if scope.pagination else None
            if actual_token != expected_token:
                reasons.append(REASON_PAGINATION_MISMATCH)
                break
        parsed = consume_report_page(response, scope)
        parsed_pages.append(parsed)
        if parsed.status != STATUS_COMPLETE:
            reasons.extend(parsed.partial_reasons)
            break
        next_token = (
            parsed.response_pagination.get("next_page_token")
            if parsed.response_pagination is not None
            else None
        )
        if next_token is not None:
            if next_token in seen_next_tokens:
                reasons.append(REASON_PAGINATION_CYCLE)
                break
            seen_next_tokens.add(next_token)
        expected_token = next_token

    if not reasons and expected_token is not None:
        reasons.append(REASON_TRUNCATED_PAGINATION)

    terminal = parsed_pages[-1]
    if REASON_PAGINATION_CYCLE in reasons or REASON_PAGINATION_MISMATCH in reasons:
        overall_status = STATUS_MALFORMED
    elif terminal.status != STATUS_COMPLETE:
        overall_status = terminal.status
    elif REASON_TRUNCATED_PAGINATION in reasons:
        overall_status = STATUS_PARTIAL
    else:
        overall_status = STATUS_COMPLETE

    device_records: list[dict[str, Any]] = []
    app_records: list[dict[str, Any]] = []
    browser_records: list[dict[str, Any]] = []
    redacted: set[str] = set()
    user_data_fields: set[str] = set()
    for page in parsed_pages:
        if overall_status in (STATUS_COMPLETE, STATUS_PARTIAL):
            device_records.extend(r.to_dict() for r in page.device_records)
            app_records.extend(r.to_dict() for r in page.app_records)
            browser_records.extend(r.to_dict() for r in page.managed_browser_records)
        redacted.update(page.redacted_fields)
        user_data_fields.update(page.user_data_fields)

    return {
        "status": overall_status,
        "page_count": len(parsed_pages),
        "partial_reasons": list(dict.fromkeys(reasons)),
        "device_records": device_records,
        "app_records": app_records,
        "managed_browser_records": browser_records,
        "redacted_fields": sorted(redacted),
        "user_data_fields": sorted(user_data_fields),
        "zero_device_control_commands": True,
    }


def _project_fields(fields: Mapping[str, Any], allowed_leaves: frozenset[str]) -> dict[str, Any]:
    return {
        key: fields[key]
        for key in sorted(fields)
        if key in allowed_leaves and key not in policy.USER_DATA_ONLY_LEAVES
    }


def catalog_projection(parsed: ParsedChromeReport) -> dict[str, Any]:
    """Return strictly catalog-safe projections for hardware and software catalogs.

    Unit-scoped identifiers (``deviceId``, ``machine``, ``orgUnitId``,
    ``customer_id``, ``tenant_id``) and redacted identifiers are never admitted.
    """
    if not isinstance(parsed, ParsedChromeReport):
        raise ChromeManagementContractError("parsed must be a ParsedChromeReport")

    hardware_entries: list[dict[str, Any]] = []
    software_os_entries: list[dict[str, Any]] = []
    software_app_entries: list[dict[str, Any]] = []
    software_browser_entries: list[dict[str, Any]] = []

    for dev in parsed.device_records:
        hw = _project_fields(dev.fields, policy.HARDWARE_CATALOG_SAFE_LEAVES)
        if dev.hardware_category is not None:
            hw["hardwareCategory"] = dev.hardware_category
        if hw:
            hardware_entries.append(hw)
        os_ver = _project_fields(dev.fields, frozenset({"osVersion"}))
        if os_ver:
            software_os_entries.append(os_ver)

    for app in parsed.app_records:
        sw_app = _project_fields(app.fields, policy.SOFTWARE_CATALOG_SAFE_LEAVES)
        if sw_app:
            software_app_entries.append(sw_app)

    for br in parsed.managed_browser_records:
        sw_br = _project_fields(br.fields, policy.SOFTWARE_CATALOG_SAFE_LEAVES)
        if sw_br:
            sw_br["profile_scoped"] = br.profile_scoped
            software_browser_entries.append(sw_br)

    projection = {
        "hardware_catalog": hardware_entries,
        "software_catalog": {
            "operating_systems": software_os_entries,
            "applications": software_app_entries,
            "managed_browsers": software_browser_entries,
        },
        "redacted_from_catalog": sorted(
            set(parsed.redacted_fields)
            | {
                f.rsplit(".", 1)[-1]
                for f in parsed.user_data_fields
            }
        ),
    }
    for path in _user_data_paths(
        {
            "hardware_catalog": projection["hardware_catalog"],
            "software_catalog": projection["software_catalog"],
        }
    ):
        raise ChromeManagementContractError(
            f"catalog projection would carry user_data field {path!r}"
        )
    return projection


def to_observation_envelope(
    parsed: ParsedChromeReport,
    *,
    source_id: str,
    ingested_at: str,
) -> dict[str, Any]:
    """Emit a ``schemas/observations/v1.json``-compatible user_data envelope."""
    if not isinstance(parsed, ParsedChromeReport):
        raise ChromeManagementContractError("parsed must be a ParsedChromeReport")
    if not isinstance(source_id, str) or not _UUID.fullmatch(source_id):
        raise ChromeManagementContractError("source_id must be a lowercase UUID")
    if not isinstance(ingested_at, str) or not _TIMESTAMP.fullmatch(ingested_at):
        raise ChromeManagementContractError(
            "ingested_at must be an ISO-8601 UTC timestamp ending in Z"
        )

    device_uuid = parsed.scope.device_id or str(
        uuid.uuid5(_OBSERVATION_NS, f"{parsed.scope.tenant_id}:{parsed.scope.customer_id}")
    )
    observation_id = str(
        uuid.uuid5(_OBSERVATION_NS, f"{source_id}:{parsed.source_record_id}")
    )
    state_map = {
        STATUS_COMPLETE: "observed",
        STATUS_PARTIAL: "partial",
        STATUS_UNKNOWN: "unknown",
        STATUS_UNSUPPORTED: "unknown",
        STATUS_DENIED: "unknown",
        STATUS_MALFORMED: "conflicting",
    }
    return {
        "source_id": source_id,
        "source_record_id": parsed.source_record_id,
        "device_id": device_uuid,
        "observation_id": observation_id,
        "observed_at": parsed.scope.queried_at,
        "ingested_at": ingested_at,
        "schema_version": SCHEMA_VERSION,
        "collector_version": parsed.scope.collector_version,
        "raw_value": {
            "report_type": parsed.scope.report_type,
            "management_state": parsed.management_state,
            "redacted_fields": list(parsed.redacted_fields),
        },
        "normalized_value": {
            "device_records": [r.to_dict() for r in parsed.device_records],
            "app_records": [r.to_dict() for r in parsed.app_records],
            "managed_browser_records": [
                r.to_dict() for r in parsed.managed_browser_records
            ],
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": state_map[parsed.status],
            "reasons": list(parsed.partial_reasons),
        },
    }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic Chrome Management fixture bundle."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ChromeManagementContractError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ChromeManagementContractError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate synthetic fixture metadata, scopes, and required test categories."""
    if not isinstance(document, Mapping):
        raise ChromeManagementContractError("fixture must be an object")
    keys = set(document)
    if keys - FIXTURE_FIELDS:
        raise ChromeManagementContractError(
            f"unknown fixture fields: {sorted(keys - FIXTURE_FIELDS)}"
        )
    if FIXTURE_FIELDS - keys:
        raise ChromeManagementContractError(
            f"missing fixture fields: {sorted(FIXTURE_FIELDS - keys)}"
        )
    if document["synthetic"] is not True:
        raise ChromeManagementContractError("fixture must be labeled synthetic")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise ChromeManagementContractError("description must be a non-empty string")

    meta = document["chrome_management"]
    if not isinstance(meta, Mapping) or set(meta) != META_FIELDS:
        raise ChromeManagementContractError(
            f"chrome_management must have exactly {sorted(META_FIELDS)}"
        )
    expected_meta = {
        "documentation_root": policy.CHROME_MANAGEMENT_DOCS_ROOT,
        "reports_reference": policy.CHROME_MANAGEMENT_REPORTS_REF,
        "api_service": policy.API_SERVICE,
        "api_version": policy.API_VERSION,
        "read_at": policy.DOCUMENTATION_READ_AT,
        "required_scope": policy.REQUIRED_READONLY_SCOPE,
        "platform_matrix_platform": policy.PLATFORM_MATRIX_PLATFORM,
        "platform_matrix_status": policy.PLATFORM_MATRIX_STATUS,
    }
    for field, expected_val in expected_meta.items():
        if meta[field] != expected_val:
            raise ChromeManagementContractError(
                f"chrome_management.{field} does not match pinned policy"
            )

    base = document["base_scope"]
    scope_fields = {
        "tenant_id",
        "customer_id",
        "enrollment_state",
        "granted_scopes",
        "queried_at",
        "device_id",
        "org_unit_id",
        "app_id",
        "pagination",
    }
    if not isinstance(base, Mapping) or set(base) != scope_fields:
        raise ChromeManagementContractError(
            f"base_scope must have exactly {sorted(scope_fields)}"
        )

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise ChromeManagementContractError("cases must be a non-empty list")

    ids: set[str] = set()
    tags: set[str] = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        if not isinstance(raw, Mapping):
            raise ChromeManagementContractError(f"{where} must be an object")
        ckeys = set(raw)
        if CASE_FIELDS - ckeys:
            raise ChromeManagementContractError(
                f"{where} missing fields: {sorted(CASE_FIELDS - ckeys)}"
            )
        if ckeys - CASE_FIELDS - CASE_OPTIONAL_FIELDS:
            raise ChromeManagementContractError(
                f"{where} has unknown fields: {sorted(ckeys - CASE_FIELDS - CASE_OPTIONAL_FIELDS)}"
            )
        case_id = raw["id"]
        if not isinstance(case_id, str) or not _CASE_ID.fullmatch(case_id):
            raise ChromeManagementContractError(f"{where}.id must be kebab-case")
        if case_id in ids:
            raise ChromeManagementContractError(f"{where}.id is duplicated")
        ids.add(case_id)
        if not isinstance(raw["report_type"], str) or not raw["report_type"]:
            raise ChromeManagementContractError(f"{where}.report_type must be non-empty")
        if not isinstance(raw["scope"], Mapping):
            raise ChromeManagementContractError(f"{where}.scope must be an object")
        if raw["scope"].keys() - scope_fields:
            raise ChromeManagementContractError(f"{where}.scope has unknown fields")

        expected = raw["expected"]
        if not isinstance(expected, Mapping) or set(expected) != EXPECTED_FIELDS:
            raise ChromeManagementContractError(
                f"{where}.expected must have exactly {sorted(EXPECTED_FIELDS)}"
            )
        if expected["status"] not in STATUSES:
            raise ChromeManagementContractError(f"{where}.expected.status is unknown")
        if expected["management_state"] not in policy.ENROLLMENT_STATES:
            raise ChromeManagementContractError(
                f"{where}.expected.management_state is unknown"
            )
        for name in (
            "partial_reasons",
            "missing_scopes",
            "redacted_fields",
            "user_data_fields",
        ):
            if not isinstance(expected[name], list) or not all(
                isinstance(v, str) for v in expected[name]
            ):
                raise ChromeManagementContractError(
                    f"{where}.expected.{name} must be a list of strings"
                )
        for name in ("device_records", "app_records", "managed_browser_records"):
            if not isinstance(expected[name], list):
                raise ChromeManagementContractError(
                    f"{where}.expected.{name} must be a list"
                )

        case_tags = raw["tags"]
        if not isinstance(case_tags, list) or not all(
            isinstance(tag, str) and tag in TAGS for tag in case_tags
        ):
            raise ChromeManagementContractError(f"{where}.tags are invalid")
        tags.update(case_tags)

    if REQUIRED_TAGS - tags:
        raise ChromeManagementContractError(
            f"missing required replay categories: {sorted(REQUIRED_TAGS - tags)}"
        )
    return document


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the replay cases as Markdown."""
    lines = [
        "| case | report_type | enrollment | status | page_token |",
        "|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        scope = case["scope"]
        page_token = ""
        if isinstance(scope.get("pagination"), Mapping):
            tok = scope["pagination"].get("page_token")
            page_token = str(tok) if tok is not None else "page-0"
        lines.append(
            f"| `{case['id']}` | {case['report_type']} | "
            f"{scope.get('enrollment_state', 'managed')} | {case['expected']['status']} | {page_token} |"
        )
    return "\n".join(lines)
