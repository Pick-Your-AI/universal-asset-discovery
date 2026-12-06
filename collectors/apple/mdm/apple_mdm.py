"""Parse approved Apple MDM inventory responses into source-scoped records.

Stdlib only (Python 3.12+). The parser never talks to a device, never runs a
command and never performs device control: it consumes a recorded JSON
response for ``DeviceInformation``, ``InstalledApplicationList`` or
``SecurityInfo`` and emits one record that keeps the query scope, enrollment
mode, query time, pagination and a partial-status reason.

Unit serials, UDIDs, IMEIs, MAC addresses and enrollment identifiers are
retained only in the ``user_data`` record and are never admitted to a shared
catalog. Dropped payload keys are recorded by name, never by value.

Input contract: the synthetic fixture in ``fixtures.json``. Unknown commands,
unknown enrollment modes and malformed responses fail closed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
from typing import Any

import apple_mdm_policy as policy

SCHEMA_VERSION = "1.0.0"
SOURCE = "apple_mdm"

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

REASON_DEVICE_CONTROL = "device_control_or_unknown_command"
REASON_UNSUPPORTED_ENROLLMENT = "unsupported_enrollment_mode"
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
REASON_HARDWARE_WITHHELD = "hardware_identifiers_withheld"
REASON_UNEXPECTED_HARDWARE = "unexpected_hardware_identifiers"
REASON_MISSING_ENROLLMENT_ID = "missing_enrollment_id"
REASON_MISSING_UDID = "missing_udid"
REASON_ENROLLMENT_MISMATCH = "enrollment_mode_mismatch"
REASON_MANAGED_APPS_ONLY = "managed_apps_only_required"

REQUIRED_TAGS = frozenset({"allowed", "byod", "denied", "unsupported", "pagination"})
TAGS = frozenset(
    {
        "allowed",
        "byod",
        "denied",
        "unsupported",
        "pagination",
        "redacted",
        "malformed",
        "deferred",
        "supervised",
        "partial",
    }
)

CASE_FIELDS = frozenset({"id", "command", "scope", "response", "expected", "tags"})
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset(
    {
        "status",
        "partial_reasons",
        "enrollment_identifiers",
        "device_information",
        "installed_applications",
        "security_info",
        "redacted_fields",
        "user_data_fields",
    }
)
FIXTURE_FIELDS = frozenset(
    {"synthetic", "description", "apple_mdm", "base_scope", "cases"}
)
APPLE_FIELDS = frozenset(
    {"documentation_root", "read_at", "project_platforms", "platform_matrix_status"}
)

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_CASE_ID = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")


class MdmContractError(ValueError):
    """Raised when a scope, response or fixture violates the contract."""


@dataclass(frozen=True)
class Pagination:
    """Opaque MDM-service page descriptor retained with the query scope."""

    page_index: int
    page_size: int
    total: int | None = None
    next_token: str | None = None

    def __post_init__(self) -> None:
        if (
            isinstance(self.page_index, bool)
            or not isinstance(self.page_index, int)
            or self.page_index < 0
        ):
            raise MdmContractError("pagination.page_index must be an integer >= 0")
        if (
            isinstance(self.page_size, bool)
            or not isinstance(self.page_size, int)
            or not 1 <= self.page_size <= 1000
        ):
            raise MdmContractError("pagination.page_size must be an integer in 1..1000")
        if self.total is not None and (
            isinstance(self.total, bool)
            or not isinstance(self.total, int)
            or self.total < 0
        ):
            raise MdmContractError("pagination.total must be null or an integer >= 0")
        if self.next_token is not None and (
            not isinstance(self.next_token, str) or not 0 < len(self.next_token) <= 256
        ):
            raise MdmContractError(
                "pagination.next_token must be null or a string of 1..256 chars"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "page_index": self.page_index,
            "page_size": self.page_size,
            "total": self.total,
            "next_token": self.next_token,
        }


@dataclass(frozen=True)
class QueryScope:
    """Who/where/when of one inventory query, retained with the record."""

    tenant_id: str
    device_id: str
    enrollment_mode: str
    command: str
    queried_at: str
    managed_apps_only: bool | None = None
    pagination: Pagination | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not _UUID.fullmatch(self.tenant_id):
            raise MdmContractError("tenant_id must be a lowercase UUID")
        if not isinstance(self.device_id, str) or not _UUID.fullmatch(self.device_id):
            raise MdmContractError("device_id must be a lowercase UUID")
        if self.enrollment_mode not in {
            *policy.ENROLLMENT_MODES,
            policy.UNKNOWN_ENROLLMENT,
        }:
            raise MdmContractError(
                f"unsupported enrollment_mode {self.enrollment_mode!r}"
            )
        if not isinstance(self.command, str) or not self.command:
            raise MdmContractError("command must be a non-empty string")
        if not isinstance(self.queried_at, str) or not _TIMESTAMP.fullmatch(
            self.queried_at
        ):
            raise MdmContractError(
                "queried_at must be an ISO-8601 UTC timestamp ending in Z"
            )
        try:
            datetime.fromisoformat(self.queried_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise MdmContractError("queried_at is not a valid timestamp") from exc
        if self.managed_apps_only is not None and not isinstance(
            self.managed_apps_only, bool
        ):
            raise MdmContractError("managed_apps_only must be null or a boolean")
        if self.pagination is not None and not isinstance(self.pagination, Pagination):
            raise MdmContractError("pagination must be null or a Pagination")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "enrollment_mode": self.enrollment_mode,
            "command": self.command,
            "queried_at": self.queried_at,
            "managed_apps_only": self.managed_apps_only,
            "pagination": self.pagination.to_dict()
            if self.pagination is not None
            else None,
        }


@dataclass(frozen=True)
class ParsedInventory:
    """One source-scoped inventory record."""

    scope: QueryScope
    status: str
    partial_reasons: tuple[str, ...]
    device_information: Mapping[str, Any]
    installed_applications: tuple[Mapping[str, Any], ...]
    security_info: Mapping[str, Any]
    enrollment_identifiers: Mapping[str, Any]
    errors: tuple[Mapping[str, Any], ...]
    redacted_fields: tuple[str, ...]
    user_data_fields: tuple[str, ...]
    source_record_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": SOURCE,
            "source_record_id": self.source_record_id,
            "collection": "user_data",
            "query_scope": self.scope.to_dict(),
            "status": self.status,
            "partial_reasons": list(self.partial_reasons),
            "device_information": dict(self.device_information),
            "installed_applications": [
                dict(app) for app in self.installed_applications
            ],
            "security_info": dict(self.security_info),
            "enrollment_identifiers": dict(self.enrollment_identifiers),
            "errors": [dict(error) for error in self.errors],
            "user_data_fields": list(self.user_data_fields),
            "redacted_fields": list(self.redacted_fields),
            "zero_device_control_commands": True,
        }


def _sanitize(value: Any, limit: int = policy.MAX_ERROR_DESCRIPTION) -> str:
    text = " ".join(str(value).split())
    return text[:limit]


def _retain(
    payload: Mapping[str, Any], allowed: frozenset[str]
) -> tuple[dict[str, Any], set[str]]:
    retained = {key: payload[key] for key in sorted(payload) if key in allowed}
    dropped = {str(key) for key in payload if key not in allowed}
    return retained, dropped


def _parse_error_chain(chain: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(chain, list):
        return ()
    errors = []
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


def _source_record_id(scope: QueryScope, response: Any) -> str:
    canonical = json.dumps(response, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"apple-mdm:{scope.command}:{digest}"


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


def _record(
    scope: QueryScope,
    response: Any,
    *,
    status: str,
    partial_reasons: tuple[str, ...] = (),
    device_information: Mapping[str, Any] | None = None,
    installed_applications: tuple[Mapping[str, Any], ...] = (),
    security_info: Mapping[str, Any] | None = None,
    errors: tuple[Mapping[str, Any], ...] = (),
    redacted_fields: set[str] | None = None,
) -> ParsedInventory:
    if status not in STATUSES:
        raise MdmContractError(f"unknown status {status!r}")
    enrollment = (
        {
            key: response[key]
            for key in sorted(response)
            if key in policy.ENVELOPE_RETAINED
        }
        if isinstance(response, Mapping) and status != STATUS_UNSUPPORTED
        else {}
    )
    provisional = {
        "query_scope": {"tenant_id": scope.tenant_id, "device_id": scope.device_id},
        "device_information": dict(device_information or {}),
        "installed_applications": [dict(app) for app in installed_applications],
        "security_info": dict(security_info or {}),
        "enrollment_identifiers": enrollment,
    }
    return ParsedInventory(
        scope=scope,
        status=status,
        partial_reasons=tuple(partial_reasons),
        device_information=dict(device_information or {}),
        installed_applications=installed_applications,
        security_info=dict(security_info or {}),
        enrollment_identifiers=enrollment,
        errors=errors,
        redacted_fields=tuple(sorted(redacted_fields or ())),
        user_data_fields=tuple(sorted(_user_data_paths(provisional))),
        source_record_id=_source_record_id(scope, response),
    )


def parse_inventory_response(response: Any, scope: QueryScope) -> ParsedInventory:
    """Parse one recorded inventory response under the query scope."""
    if not isinstance(scope, QueryScope):
        raise MdmContractError("scope must be a QueryScope")
    if policy.classify_command(scope.command) != "inventory":
        return _record(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_DEVICE_CONTROL,),
        )
    if scope.enrollment_mode == policy.UNKNOWN_ENROLLMENT:
        return _record(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_UNSUPPORTED_ENROLLMENT,),
        )
    if not isinstance(response, Mapping):
        return _record(
            scope,
            response,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_RESPONSE_NOT_OBJECT,),
        )
    status = response.get("Status")
    if status not in policy.RESPONSE_STATUSES:
        return _record(
            scope,
            response,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_UNKNOWN_STATUS,),
        )
    if status == "Error":
        errors = _parse_error_chain(response.get("ErrorChain"))
        reason = REASON_ERROR_CHAIN if errors else REASON_ERROR_STATUS
        return _record(
            scope,
            response,
            status=STATUS_DENIED,
            partial_reasons=(reason,),
            errors=errors,
        )
    if status == "NotNow":
        return _record(
            scope, response, status=STATUS_DEFERRED, partial_reasons=(REASON_NOT_NOW,)
        )
    if status == "Idle":
        return _record(
            scope, response, status=STATUS_PARTIAL, partial_reasons=(REASON_IDLE,)
        )
    if status == "CommandFormatError":
        return _record(
            scope,
            response,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_COMMAND_FORMAT,),
        )

    reasons: list[str] = []
    redacted: set[str] = set()
    device_information: Mapping[str, Any] = {}
    installed_applications: tuple[Mapping[str, Any], ...] = ()
    security_info: Mapping[str, Any] = {}

    if scope.command == "DeviceInformation":
        query_responses = response.get("QueryResponses")
        if not isinstance(query_responses, Mapping):
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_QUERY_RESPONSES,),
            )
        retained, dropped = _retain(query_responses, policy.DEVICE_INFORMATION_RETAINED)
        redacted |= dropped
        if scope.enrollment_mode == policy.BYOD_USER_ENROLLMENT:
            withheld = set(retained) & policy.DEVICE_INFORMATION_USER_DATA
            for key in withheld:
                del retained[key]
            redacted |= withheld
            reasons.append(REASON_HARDWARE_WITHHELD)
            if withheld:
                reasons.append(REASON_UNEXPECTED_HARDWARE)
            if "EnrollmentID" not in response:
                reasons.append(REASON_MISSING_ENROLLMENT_ID)
        elif "IsSupervised" in retained and retained["IsSupervised"] is not True:
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_ENROLLMENT_MISMATCH,),
            )
        if scope.enrollment_mode == policy.SUPERVISED and "UDID" not in response:
            reasons.append(REASON_MISSING_UDID)
        device_information = retained

    elif scope.command == "InstalledApplicationList":
        if (
            scope.enrollment_mode == policy.BYOD_USER_ENROLLMENT
            and policy.MANAGED_APPS_ONLY_REQUIRED[policy.BYOD_USER_ENROLLMENT]
            and scope.managed_apps_only is not True
        ):
            return _record(
                scope,
                response,
                status=STATUS_DENIED,
                partial_reasons=(REASON_MANAGED_APPS_ONLY,),
            )
        applications = response.get("InstalledApplicationList")
        if not isinstance(applications, list):
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_APP_LIST,),
            )
        if len(applications) > policy.MAX_APPLICATIONS:
            applications = applications[: policy.MAX_APPLICATIONS]
            reasons.append(REASON_APPLICATION_LIMIT)
        parsed = []
        for index, application in enumerate(applications):
            if not isinstance(application, Mapping):
                return _record(
                    scope,
                    response,
                    status=STATUS_MALFORMED,
                    partial_reasons=(f"{REASON_APPLICATION_ITEM}[{index}]",),
                )
            retained, dropped = _retain(
                application, policy.INSTALLED_APPLICATION_RETAINED
            )
            redacted |= dropped
            parsed.append(retained)
        installed_applications = tuple(parsed)

    else:  # SecurityInfo
        info = response.get("SecurityInfo")
        if not isinstance(info, Mapping):
            return _record(
                scope,
                response,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_SECURITY_INFO,),
            )
        retained, dropped = _retain(info, policy.SECURITY_INFO_RETAINED)
        redacted |= dropped
        security_info = retained

    status_value = STATUS_PARTIAL if reasons else STATUS_COMPLETE
    return _record(
        scope,
        response,
        status=status_value,
        partial_reasons=tuple(reasons),
        device_information=device_information,
        installed_applications=installed_applications,
        security_info=security_info,
        redacted_fields=redacted,
    )


def catalog_projection(inventory: ParsedInventory) -> dict[str, Any]:
    """Return only catalog-safe product identity, never unit identifiers."""
    if not isinstance(inventory, ParsedInventory):
        raise MdmContractError("inventory must be a ParsedInventory")
    hardware = {
        key: inventory.device_information[key]
        for key in (
            "ModelName",
            "Model",
            "ModelNumber",
            "ProductName",
            "IsAppleSilicon",
        )
        if key in inventory.device_information
    }
    operating_system = {
        key: inventory.device_information[key]
        for key in ("OSVersion", "BuildVersion")
        if key in inventory.device_information
    }
    applications = [
        {
            key: app[key]
            for key in ("Identifier", "Name", "Version", "ShortVersion", "Source")
            if key in app
        }
        for app in inventory.installed_applications
    ]
    projection = {
        "hardware_catalog": hardware,
        "software_catalog": {
            "operating_system": operating_system,
            "applications": applications,
        },
    }
    for path in _user_data_paths(projection):
        raise MdmContractError(
            f"catalog projection would carry user_data field {path!r}"
        )
    return projection


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic Apple MDM fixture."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise MdmContractError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MdmContractError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate the fixture shape, scope and required replay categories."""
    if not isinstance(document, Mapping):
        raise MdmContractError("fixture must be an object")
    keys = set(document)
    if keys - FIXTURE_FIELDS:
        raise MdmContractError(
            f"unknown fixture fields: {sorted(keys - FIXTURE_FIELDS)}"
        )
    if FIXTURE_FIELDS - keys:
        raise MdmContractError(
            f"missing fixture fields: {sorted(FIXTURE_FIELDS - keys)}"
        )
    if document["synthetic"] is not True:
        raise MdmContractError("fixture must be labeled synthetic")
    if (
        not isinstance(document["description"], str)
        or not document["description"].strip()
    ):
        raise MdmContractError("description must be a non-empty string")
    apple = document["apple_mdm"]
    if not isinstance(apple, Mapping) or set(apple) != APPLE_FIELDS:
        raise MdmContractError(f"apple_mdm must have exactly {sorted(APPLE_FIELDS)}")
    if apple["documentation_root"] != policy.APPLE_MDM_DOCUMENTATION_ROOT:
        raise MdmContractError("apple_mdm.documentation_root does not match the pin")
    if apple["read_at"] != policy.DOCUMENTATION_READ_AT:
        raise MdmContractError("apple_mdm.read_at does not match the pin")
    if list(apple["project_platforms"]) != sorted(policy.PROJECT_PLATFORMS):
        raise MdmContractError("apple_mdm.project_platforms does not match the policy")
    if apple["platform_matrix_status"] != policy.PLATFORM_MATRIX_STATUS:
        raise MdmContractError(
            "apple_mdm.platform_matrix_status does not match the policy"
        )

    base = document["base_scope"]
    if not isinstance(base, Mapping):
        raise MdmContractError("base_scope must be an object")
    scope_fields = {
        "tenant_id",
        "device_id",
        "enrollment_mode",
        "queried_at",
        "managed_apps_only",
        "pagination",
    }
    if set(base) != scope_fields:
        raise MdmContractError(f"base_scope must have exactly {sorted(scope_fields)}")

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise MdmContractError("cases must be a non-empty list")
    ids = set()
    tags = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        if not isinstance(raw, Mapping):
            raise MdmContractError(f"{where} must be an object")
        keys = set(raw)
        if CASE_FIELDS - keys:
            raise MdmContractError(
                f"{where} missing fields: {sorted(CASE_FIELDS - keys)}"
            )
        if keys - CASE_FIELDS - CASE_OPTIONAL_FIELDS:
            raise MdmContractError(
                f"{where} has unknown fields: {sorted(keys - CASE_FIELDS - CASE_OPTIONAL_FIELDS)}"
            )
        case_id = raw["id"]
        if not isinstance(case_id, str) or not _CASE_ID.fullmatch(case_id):
            raise MdmContractError(f"{where}.id must be kebab-case")
        if case_id in ids:
            raise MdmContractError(f"{where}.id is duplicated")
        ids.add(case_id)
        if not isinstance(raw["command"], str) or not raw["command"]:
            raise MdmContractError(f"{where}.command must be a non-empty string")
        if not isinstance(raw["scope"], Mapping):
            raise MdmContractError(f"{where}.scope must be an object")
        if raw["scope"].keys() - scope_fields:
            raise MdmContractError(f"{where}.scope has unknown fields")
        expected = raw["expected"]
        if not isinstance(expected, Mapping) or set(expected) != EXPECTED_FIELDS:
            raise MdmContractError(
                f"{where}.expected must have exactly {sorted(EXPECTED_FIELDS)}"
            )
        if expected["status"] not in STATUSES:
            raise MdmContractError(f"{where}.expected.status is unknown")
        for name in ("partial_reasons", "redacted_fields", "user_data_fields"):
            if not isinstance(expected[name], list) or not all(
                isinstance(v, str) for v in expected[name]
            ):
                raise MdmContractError(
                    f"{where}.expected.{name} must be a list of strings"
                )
        if not isinstance(expected["installed_applications"], list):
            raise MdmContractError(
                f"{where}.expected.installed_applications must be a list"
            )
        for name in ("enrollment_identifiers", "device_information", "security_info"):
            if not isinstance(expected[name], Mapping):
                raise MdmContractError(f"{where}.expected.{name} must be an object")
        case_tags = raw["tags"]
        if not isinstance(case_tags, list) or not all(
            isinstance(tag, str) and tag in TAGS for tag in case_tags
        ):
            raise MdmContractError(f"{where}.tags are invalid")
        tags.update(case_tags)
    if REQUIRED_TAGS - tags:
        raise MdmContractError(
            f"missing required replay categories: {sorted(REQUIRED_TAGS - tags)}"
        )
    return document


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the replay cases as Markdown."""
    lines = ["| case | command | enrollment | status | page |", "|---|---|---|---|---|"]
    for case in fixture["cases"]:
        scope = case["scope"]
        page = ""
        if isinstance(scope.get("pagination"), Mapping):
            page = str(scope["pagination"].get("page_index"))
        lines.append(
            f"| `{case['id']}` | {case['command']} | "
            f"{scope.get('enrollment_mode', 'supervised')} | {case['expected']['status']} | {page} |"
        )
    return "\n".join(lines)
