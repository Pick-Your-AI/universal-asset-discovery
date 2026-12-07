"""Enforce Apple User Enrollment (BYOD) privacy boundary (UAD-E11-WP09-T01, #780).

Stdlib only (Python 3.12+). 100% offline.

Core invariants:
1. Only management-scoped inventory is stored in ``user_data``.
2. Personal app lists and out-of-policy device identifiers (``UDID``,
   ``SerialNumber``, ``IMEI``, ``MEID``, MAC addresses, ``PersonalAppleID``,
   recovery keys, push tokens) are discarded **before** persistence rather than
   masked after persistence.
3. Absent, unverified, expired, mismatched, or removed User Enrollment proof
   fails closed with zero inventory persisted.
4. Managed removal purges stored management-scoped records for the removed
   enrollment (or updates the active managed-app scope without claiming
   whole-device uninstallation or touching personal data).
5. Passive discovery only (``zero_device_control_commands=True``,
   ``compute_opt_in_granted=False``). Unit-specific records stay in
   ``user_data``; shared catalogs receive only unlinked product identity.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

try:
    import e11_wp09_apple_byod_policy as policy
except ImportError:  # pragma: no cover - fallback when loaded by file path
    _policy_path = Path(__file__).resolve().with_name("e11_wp09_apple_byod_policy.py")
    _spec = importlib.util.spec_from_file_location("e11_wp09_apple_byod_policy", _policy_path)
    if _spec is None or _spec.loader is None:
        raise ImportError(f"cannot load policy module at {_policy_path}")
    policy = importlib.util.module_from_spec(_spec)
    sys.modules[_spec.name] = policy
    _spec.loader.exec_module(policy)

SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "e11-wp09-byod-1.0.0"
SOURCE = "apple_byod"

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

QUALITY_OBSERVED = "observed"
QUALITY_PARTIAL = "partial"
QUALITY_UNKNOWN = "unknown"
QUALITY_CONFLICTING = "conflicting"

REASON_DEVICE_CONTROL = "device_control_or_unknown_command"
REASON_UNSUPPORTED_ENROLLMENT = "unsupported_enrollment_mode"
REASON_SUPERVISED_OUTSIDE_BYOD = "supervised_mode_outside_byod_boundary"
REASON_ABSENT_PROOF = "absent_enrollment_proof"
REASON_UNVERIFIED_PROOF = "unverified_enrollment_proof"
REASON_EXPIRED_PROOF = "enrollment_proof_expired"
REASON_REVOKED_PROOF = "enrollment_revoked"
REASON_REMOVED_ENROLLMENT = "enrollment_removed"
REASON_INVALID_ENROLLMENT_TYPE = "invalid_enrollment_type_for_byod"
REASON_UNVERIFIED_MANAGED_APPLE_ACCOUNT = "unverified_managed_apple_account"
REASON_MISSING_APFS_SEPARATION = "missing_apfs_volume_separation"
REASON_PROOF_MISMATCH = "enrollment_proof_mismatch"
REASON_MISSING_RESPONSE_ENROLLMENT_ID = "missing_response_enrollment_id"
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
REASON_OUTSIDE_POLICY_IDENTIFIERS = "outside_policy_identifiers_discarded"
REASON_PERSONAL_APPS_DISCARDED = "personal_apps_discarded_pre_persistence"
REASON_UNVERIFIED_APP_SCOPE = "unverified_app_management_scope_discarded"
REASON_ENROLLMENT_MISMATCH = "enrollment_mode_mismatch"
REASON_MANAGED_APPS_ONLY = "managed_apps_only_required"

MASK_PLACEHOLDER_MARKERS = frozenset(
    {"***", "REDACTED", "[REDACTED]", "[MASKED]", "MASKED"}
)

REQUIRED_TAGS = frozenset(
    {
        "allowed",
        "personal_apps_discarded",
        "absent_proof",
        "device_ids_discarded",
        "managed_removal",
        "unsupported",
    }
)
TAGS = frozenset(
    {
        "allowed",
        "personal_apps_discarded",
        "absent_proof",
        "device_ids_discarded",
        "managed_removal",
        "unsupported",
        "denied",
        "deferred",
        "malformed",
        "partial",
        "pagination",
        "redacted",
    }
)

FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "work_item",
        "apple_byod",
        "base_scope",
        "base_proof",
        "cases",
        "removal_scenarios",
    }
)
APPLE_BYOD_FIELDS = frozenset(
    {
        "documentation_root",
        "user_enrollment_guide",
        "read_at",
        "project_platforms",
        "platform_matrix_status",
    }
)
CASE_FIELDS = frozenset(
    {"id", "command", "scope", "enrollment_proof", "response", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset(
    {
        "status",
        "quality_state",
        "persistence_allowed",
        "enrollment_proof_status",
        "partial_reasons",
        "enrollment_identifiers",
        "device_information",
        "installed_applications",
        "security_info",
        "discarded_field_names",
        "discarded_personal_apps_count",
        "discarded_device_identifiers_count",
        "user_data_fields",
    }
)

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_CASE_ID = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")


class ByodContractError(ValueError):
    """Raised when a BYOD scope, proof, response, or fixture violates the contract."""


def _validate_utc_timestamp(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise ByodContractError(
            f"{field_name} must be an ISO-8601 UTC timestamp ending in Z"
        )
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ByodContractError(f"{field_name} is not a valid timestamp") from exc
    return value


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
            raise ByodContractError("pagination.page_index must be an integer >= 0")
        if (
            isinstance(self.page_size, bool)
            or not isinstance(self.page_size, int)
            or not 1 <= self.page_size <= 1000
        ):
            raise ByodContractError("pagination.page_size must be an integer in 1..1000")
        if self.total is not None and (
            isinstance(self.total, bool)
            or not isinstance(self.total, int)
            or self.total < 0
        ):
            raise ByodContractError("pagination.total must be null or an integer >= 0")
        if self.next_token is not None and (
            not isinstance(self.next_token, str) or not 0 < len(self.next_token) <= 256
        ):
            raise ByodContractError(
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
class EnrollmentProof:
    """Cryptographic/MDM User Enrollment proof required prior to persistence."""

    enrollment_id: str
    enrollment_type: str
    proof_status: str
    managed_apple_account_verified: bool
    apfs_volume_separation: bool = True
    issued_at: str = "2026-12-06T00:00:00Z"
    proof_token: str | None = None
    enrollment_user_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.enrollment_id, str):
            raise ByodContractError("enrollment_proof.enrollment_id must be a string")
        if self.enrollment_type not in policy.VALID_ENROLLMENT_TYPES:
            raise ByodContractError(
                f"invalid enrollment_proof.enrollment_type {self.enrollment_type!r}"
            )
        if self.proof_status not in policy.VALID_PROOF_STATUSES:
            raise ByodContractError(
                f"invalid enrollment_proof.proof_status {self.proof_status!r}"
            )
        if not isinstance(self.managed_apple_account_verified, bool):
            raise ByodContractError(
                "enrollment_proof.managed_apple_account_verified must be a boolean"
            )
        if not isinstance(self.apfs_volume_separation, bool):
            raise ByodContractError(
                "enrollment_proof.apfs_volume_separation must be a boolean"
            )
        _validate_utc_timestamp(self.issued_at, "enrollment_proof.issued_at")
        if self.proof_token is not None and not isinstance(self.proof_token, str):
            raise ByodContractError("enrollment_proof.proof_token must be null or string")
        if self.enrollment_user_id is not None and not isinstance(
            self.enrollment_user_id, str
        ):
            raise ByodContractError(
                "enrollment_proof.enrollment_user_id must be null or string"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "enrollment_id": self.enrollment_id,
            "enrollment_type": self.enrollment_type,
            "proof_status": self.proof_status,
            "managed_apple_account_verified": self.managed_apple_account_verified,
            "apfs_volume_separation": self.apfs_volume_separation,
            "issued_at": self.issued_at,
            "enrollment_user_id": self.enrollment_user_id,
        }


@dataclass(frozen=True)
class ByodQueryScope:
    """Tenant/device/mode/time scope for one BYOD inventory observation."""

    tenant_id: str
    device_id: str
    enrollment_mode: str
    command: str
    queried_at: str
    managed_apps_only: bool | None = None
    pagination: Pagination | None = None
    compute_opt_in_granted: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not _UUID.fullmatch(self.tenant_id):
            raise ByodContractError("tenant_id must be a lowercase UUID")
        if not isinstance(self.device_id, str) or not _UUID.fullmatch(self.device_id):
            raise ByodContractError("device_id must be a lowercase UUID")
        if self.enrollment_mode not in policy.ALLOWED_ENROLLMENT_MODES:
            raise ByodContractError(
                f"unsupported enrollment_mode {self.enrollment_mode!r}"
            )
        if not isinstance(self.command, str) or not self.command:
            raise ByodContractError("command must be a non-empty string")
        _validate_utc_timestamp(self.queried_at, "queried_at")
        if self.managed_apps_only is not None and not isinstance(
            self.managed_apps_only, bool
        ):
            raise ByodContractError("managed_apps_only must be null or a boolean")
        if self.pagination is not None and not isinstance(self.pagination, Pagination):
            raise ByodContractError("pagination must be null or a Pagination")
        if not isinstance(self.compute_opt_in_granted, bool):
            raise ByodContractError("compute_opt_in_granted must be a boolean")
        if self.compute_opt_in_granted:
            raise ByodContractError(
                "passive BYOD discovery requires compute_opt_in_granted=False"
            )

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
            "compute_opt_in_granted": self.compute_opt_in_granted,
        }


@dataclass(frozen=True)
class ByodBoundaryDecision:
    """Pre-persistence BYOD privacy decision and optional sanitized user_data record."""

    scope: ByodQueryScope
    status: str
    quality_state: str
    persistence_allowed: bool
    storage_stage: str
    post_persistence_masking_used: bool
    enrollment_proof_status: str
    partial_reasons: tuple[str, ...]
    device_information: Mapping[str, Any]
    installed_applications: tuple[Mapping[str, Any], ...]
    security_info: Mapping[str, Any]
    enrollment_identifiers: Mapping[str, Any]
    errors: tuple[Mapping[str, Any], ...]
    discarded_field_names: tuple[str, ...]
    discarded_personal_apps_count: int
    discarded_device_identifiers_count: int
    user_data_fields: tuple[str, ...]
    unverified_fields: tuple[str, ...]
    source_record_id: str
    raw_payload_sha256: str
    persisted_record: Mapping[str, Any] | None
    zero_device_control_commands: bool = True
    passive_discovery_only: bool = True
    compute_opt_in_granted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": SOURCE,
            "source_record_id": self.source_record_id,
            "collection": "user_data",
            "query_scope": self.scope.to_dict(),
            "status": self.status,
            "quality_state": self.quality_state,
            "persistence_allowed": self.persistence_allowed,
            "storage_stage": self.storage_stage,
            "post_persistence_masking_used": self.post_persistence_masking_used,
            "enrollment_proof_status": self.enrollment_proof_status,
            "partial_reasons": list(self.partial_reasons),
            "device_information": dict(self.device_information),
            "installed_applications": [dict(a) for a in self.installed_applications],
            "security_info": dict(self.security_info),
            "enrollment_identifiers": dict(self.enrollment_identifiers),
            "errors": [dict(e) for e in self.errors],
            "discarded_field_names": list(self.discarded_field_names),
            "discarded_personal_apps_count": self.discarded_personal_apps_count,
            "discarded_device_identifiers_count": self.discarded_device_identifiers_count,
            "user_data_fields": list(self.user_data_fields),
            "unverified_fields": list(self.unverified_fields),
            "raw_payload_sha256": self.raw_payload_sha256,
            "persisted_record": dict(self.persisted_record)
            if self.persisted_record is not None
            else None,
            "zero_device_control_commands": self.zero_device_control_commands,
            "passive_discovery_only": self.passive_discovery_only,
            "compute_opt_in_granted": self.compute_opt_in_granted,
        }


@dataclass(frozen=True)
class ByodRemovalReceipt:
    """Outcome of a managed enrollment or managed-app-scope removal event."""

    tenant_id: str
    enrollment_id: str
    event_type: str
    removed_at: str
    reason: str
    purged_records_count: int
    persisted_inventory_count_after: int
    personal_data_touched: bool = False
    whole_device_uninstall_inferred: bool = False
    zero_device_control_commands: bool = True


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _source_record_id(scope: ByodQueryScope, response: Any) -> str:
    digest = _canonical_sha256(response).split(":", 1)[1][:16]
    return f"apple-byod:{scope.command}:{digest}"


def _sanitize_text(value: Any, limit: int = policy.MAX_ERROR_DESCRIPTION) -> str:
    return " ".join(str(value).split())[:limit]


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
                "error_domain": _sanitize_text(item.get("ErrorDomain", "")),
                "description": _sanitize_text(
                    item.get("USEnglishDescription")
                    or item.get("LocalizedDescription")
                    or ""
                ),
            }
        )
    return tuple(errors)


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


def _verify_enrollment_proof(
    proof: EnrollmentProof | None, response: Any
) -> tuple[bool, str, tuple[str, ...]]:
    """Return (is_valid, proof_status, reasons)."""
    if proof is None:
        return False, "absent", (REASON_ABSENT_PROOF,)
    if not isinstance(proof, EnrollmentProof):
        raise ByodContractError("enrollment_proof must be null or an EnrollmentProof")
    if proof.proof_status == "removed":
        return False, "removed", (REASON_REMOVED_ENROLLMENT,)
    if proof.proof_status == "revoked":
        return False, "revoked", (REASON_REVOKED_PROOF,)
    if proof.proof_status == "expired":
        return False, "expired", (REASON_EXPIRED_PROOF,)
    if proof.proof_status == "absent":
        return False, "absent", (REASON_ABSENT_PROOF,)
    if proof.enrollment_type != "user_enrollment":
        return False, proof.proof_status, (REASON_INVALID_ENROLLMENT_TYPE,)
    if not proof.enrollment_id.strip():
        return False, "absent", (REASON_ABSENT_PROOF,)
    if proof.proof_status != "verified":
        return False, proof.proof_status, (REASON_UNVERIFIED_PROOF,)
    if not proof.managed_apple_account_verified:
        return False, "unverified", (REASON_UNVERIFIED_MANAGED_APPLE_ACCOUNT,)
    if not proof.apfs_volume_separation:
        return False, "unverified", (REASON_MISSING_APFS_SEPARATION,)
    if isinstance(response, Mapping):
        if response.get("EnrollmentStatus") in {"removed", "unenrolled", "revoked"}:
            return False, "removed", (REASON_REMOVED_ENROLLMENT,)
        if "EnrollmentID" in response and response["EnrollmentID"] != proof.enrollment_id:
            return False, "mismatched", (REASON_PROOF_MISMATCH,)
    return True, "verified", ()


def _classify_app_item(item: Mapping[str, Any]) -> str:
    """Classify an InstalledApplicationList item as 'managed', 'personal', or 'unverified'."""
    for key in ("ManagementScope", "Scope", "Ownership", "ManagementStatus"):
        raw = item.get(key)
        if isinstance(raw, str) and raw.strip().lower() in {"personal", "unmanaged", "user"}:
            return "personal"
    if item.get("IsManaged") is False or item.get("Managed") is False:
        return "personal"
    if item.get("IsManaged") is True or item.get("Managed") is True:
        return "managed"
    for key in ("ManagementScope", "Scope", "Ownership", "ManagementStatus"):
        raw = item.get(key)
        if isinstance(raw, str) and raw.strip().lower() == "managed":
            return "managed"
    return "unverified"


def _build_persisted_record(
    *,
    scope: ByodQueryScope,
    status: str,
    quality_state: str,
    partial_reasons: tuple[str, ...],
    enrollment_identifiers: Mapping[str, Any],
    device_information: Mapping[str, Any],
    installed_applications: tuple[Mapping[str, Any], ...],
    security_info: Mapping[str, Any],
    discarded_field_names: tuple[str, ...],
    discarded_personal_apps_count: int,
    discarded_device_identifiers_count: int,
    user_data_fields: tuple[str, ...],
    unverified_fields: tuple[str, ...],
    source_record_id: str,
    raw_payload_sha256: str,
) -> dict[str, Any]:
    """Construct the pre-persistence sanitized user_data record."""
    sanitized_raw_value: dict[str, Any] = {
        "Status": "Acknowledged",
        **dict(enrollment_identifiers),
    }
    if scope.command == "DeviceInformation":
        sanitized_raw_value["QueryResponses"] = dict(device_information)
    elif scope.command == "InstalledApplicationList":
        sanitized_raw_value["InstalledApplicationList"] = [
            dict(app) for app in installed_applications
        ]
    else:
        sanitized_raw_value["SecurityInfo"] = dict(security_info)

    normalized_value = {
        "enrollment_identifiers": dict(enrollment_identifiers),
        "device_information": dict(device_information),
        "installed_applications": [dict(app) for app in installed_applications],
        "security_info": dict(security_info),
        "personal_apps_visibility": "not_collected_out_of_policy",
        "whole_device_app_inventory_claimed": False,
        "uninstall_inferred": False,
    }
    persisted = {
        "schema_version": SCHEMA_VERSION,
        "collector_version": COLLECTOR_VERSION,
        "source": SOURCE,
        "source_record_id": source_record_id,
        "collection": "user_data",
        "storage_stage": "pre_persistence_filtered",
        "post_persistence_masking_used": False,
        "tenant_id": scope.tenant_id,
        "device_id": scope.device_id,
        "observed_at": scope.queried_at,
        "ingested_at": scope.queried_at,
        "platform_matrix_status": policy.PLATFORM_MATRIX_STATUS,
        "query_scope": scope.to_dict(),
        "status": status,
        "quality": {"state": quality_state, "reasons": list(partial_reasons)},
        "enrollment_identifiers": dict(enrollment_identifiers),
        "device_information": dict(device_information),
        "installed_applications": [dict(app) for app in installed_applications],
        "security_info": dict(security_info),
        "sanitized_raw_value": sanitized_raw_value,
        "normalized_value": normalized_value,
        "raw_payload_sha256": raw_payload_sha256,
        "persisted_payload_sha256": _canonical_sha256(normalized_value),
        "discarded_field_names": list(discarded_field_names),
        "discarded_personal_apps_count": discarded_personal_apps_count,
        "discarded_device_identifiers_count": discarded_device_identifiers_count,
        "user_data_fields": list(user_data_fields),
        "unverified_fields": list(unverified_fields),
        "catalog_id": None,
        "match_confidence": None,
        "zero_device_control_commands": True,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
    }
    return persisted


def _reject_decision(
    scope: ByodQueryScope,
    response: Any,
    *,
    status: str,
    quality_state: str,
    proof_status: str,
    partial_reasons: tuple[str, ...],
    errors: tuple[Mapping[str, Any], ...] = (),
    extra_unverified: tuple[str, ...] = (),
) -> ByodBoundaryDecision:
    unverified = tuple(
        sorted(
            {
                "device_hardware_identifiers",
                "personal_applications",
                "whole_device_app_inventory",
                "platform_matrix_verification",
                *extra_unverified,
            }
        )
    )
    user_data_fields = ("query_scope.device_id", "query_scope.tenant_id")
    return ByodBoundaryDecision(
        scope=scope,
        status=status,
        quality_state=quality_state,
        persistence_allowed=False,
        storage_stage="rejected_no_persistence",
        post_persistence_masking_used=False,
        enrollment_proof_status=proof_status,
        partial_reasons=tuple(partial_reasons),
        device_information={},
        installed_applications=(),
        security_info={},
        enrollment_identifiers={},
        errors=errors,
        discarded_field_names=(),
        discarded_personal_apps_count=0,
        discarded_device_identifiers_count=0,
        user_data_fields=user_data_fields,
        unverified_fields=unverified,
        source_record_id=_source_record_id(scope, response),
        raw_payload_sha256=_canonical_sha256(response),
        persisted_record=None,
    )


def _retain_filtered_fields(
    payload: Mapping[str, Any],
    allowed: frozenset[str],
    *,
    disallowed_identifiers: frozenset[str] = policy.BYOD_DISALLOWED_DEVICE_IDENTIFIERS,
) -> tuple[dict[str, Any], set[str], int]:
    retained: dict[str, Any] = {}
    discarded_names: set[str] = set()
    disallowed_count = 0
    for key in sorted(payload):
        if key in disallowed_identifiers:
            discarded_names.add(str(key))
            disallowed_count += 1
        elif key in allowed:
            retained[key] = payload[key]
        else:
            discarded_names.add(str(key))
    return retained, discarded_names, disallowed_count


def _scan_envelope_and_top_level(
    response: Mapping[str, Any],
) -> tuple[dict[str, Any], set[str], int, int, list[str]]:
    """Extract only allowed BYOD envelope IDs and discard top-level personal apps/device IDs."""
    enrollment_identifiers: dict[str, Any] = {}
    discarded_names: set[str] = set()
    disallowed_id_count = 0
    personal_apps_count = 0
    reasons: list[str] = []

    for key in sorted(response):
        if key in policy.BYOD_ENVELOPE_ALLOWED:
            enrollment_identifiers[key] = response[key]
        elif key in policy.BYOD_DISALLOWED_DEVICE_IDENTIFIERS:
            discarded_names.add(str(key))
            disallowed_id_count += 1
        elif key in policy.BYOD_PERSONAL_APP_KEYS:
            discarded_names.add(str(key))
            val = response[key]
            personal_apps_count += len(val) if isinstance(val, list) else 1

    if disallowed_id_count > 0:
        reasons.extend((REASON_UNEXPECTED_HARDWARE, REASON_OUTSIDE_POLICY_IDENTIFIERS))
    if personal_apps_count > 0:
        reasons.append(REASON_PERSONAL_APPS_DISCARDED)
    return (
        enrollment_identifiers,
        discarded_names,
        disallowed_id_count,
        personal_apps_count,
        reasons,
    )


def enforce_byod_privacy_boundary(
    response: Any,
    scope: ByodQueryScope,
    *,
    enrollment_proof: EnrollmentProof | None = None,
) -> ByodBoundaryDecision:
    """Enforce Apple User Enrollment privacy boundary before any persistence."""
    if not isinstance(scope, ByodQueryScope):
        raise ByodContractError("scope must be a ByodQueryScope")

    if policy.classify_command(scope.command) != "inventory":
        return _reject_decision(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            quality_state=QUALITY_UNKNOWN,
            proof_status="not_evaluated",
            partial_reasons=(REASON_DEVICE_CONTROL,),
        )

    if scope.enrollment_mode == policy.UNKNOWN_ENROLLMENT:
        return _reject_decision(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            quality_state=QUALITY_UNKNOWN,
            proof_status="not_evaluated",
            partial_reasons=(REASON_UNSUPPORTED_ENROLLMENT,),
        )

    if scope.enrollment_mode != policy.BYOD_USER_ENROLLMENT:
        return _reject_decision(
            scope,
            response,
            status=STATUS_UNSUPPORTED,
            quality_state=QUALITY_UNKNOWN,
            proof_status="not_evaluated",
            partial_reasons=(REASON_SUPERVISED_OUTSIDE_BYOD,),
        )

    proof_valid, proof_status, proof_reasons = _verify_enrollment_proof(
        enrollment_proof, response
    )
    if not proof_valid:
        extra = (
            ("unverified_enrollment_proof",)
            if proof_status != "verified"
            else ()
        )
        return _reject_decision(
            scope,
            response,
            status=STATUS_DENIED,
            quality_state=QUALITY_UNKNOWN,
            proof_status=proof_status,
            partial_reasons=proof_reasons,
            extra_unverified=extra,
        )

    if not isinstance(response, Mapping):
        return _reject_decision(
            scope,
            response,
            status=STATUS_MALFORMED,
            quality_state=QUALITY_UNKNOWN,
            proof_status=proof_status,
            partial_reasons=(REASON_RESPONSE_NOT_OBJECT,),
        )

    resp_status = response.get("Status")
    if resp_status not in policy.RESPONSE_STATUSES:
        return _reject_decision(
            scope,
            response,
            status=STATUS_MALFORMED,
            quality_state=QUALITY_UNKNOWN,
            proof_status=proof_status,
            partial_reasons=(REASON_UNKNOWN_STATUS,),
        )
    if resp_status == "Error":
        errors = _parse_error_chain(response.get("ErrorChain"))
        return _reject_decision(
            scope,
            response,
            status=STATUS_DENIED,
            quality_state=QUALITY_UNKNOWN,
            proof_status=proof_status,
            partial_reasons=(REASON_ERROR_CHAIN if errors else REASON_ERROR_STATUS,),
            errors=errors,
        )
    if resp_status == "NotNow":
        return _reject_decision(
            scope,
            response,
            status=STATUS_DEFERRED,
            quality_state=QUALITY_UNKNOWN,
            proof_status=proof_status,
            partial_reasons=(REASON_NOT_NOW,),
        )
    if resp_status == "Idle":
        return _reject_decision(
            scope,
            response,
            status=STATUS_PARTIAL,
            quality_state=QUALITY_UNKNOWN,
            proof_status=proof_status,
            partial_reasons=(REASON_IDLE,),
        )
    if resp_status == "CommandFormatError":
        return _reject_decision(
            scope,
            response,
            status=STATUS_MALFORMED,
            quality_state=QUALITY_UNKNOWN,
            proof_status=proof_status,
            partial_reasons=(REASON_COMMAND_FORMAT,),
        )

    if "EnrollmentID" not in response or not str(response.get("EnrollmentID", "")).strip():
        return _reject_decision(
            scope,
            response,
            status=STATUS_DENIED,
            quality_state=QUALITY_UNKNOWN,
            proof_status=proof_status,
            partial_reasons=(REASON_MISSING_RESPONSE_ENROLLMENT_ID,),
        )

    (
        enrollment_identifiers,
        discarded_names,
        disallowed_id_count,
        personal_apps_count,
        reasons,
    ) = _scan_envelope_and_top_level(response)

    device_information: dict[str, Any] = {}
    installed_applications: list[dict[str, Any]] = []
    security_info: dict[str, Any] = {}

    if scope.command == "DeviceInformation":
        query_responses = response.get("QueryResponses")
        if not isinstance(query_responses, Mapping):
            return _reject_decision(
                scope,
                response,
                status=STATUS_MALFORMED,
                quality_state=QUALITY_UNKNOWN,
                proof_status=proof_status,
                partial_reasons=(REASON_MISSING_QUERY_RESPONSES,),
            )
        if query_responses.get("IsSupervised") is True:
            return _reject_decision(
                scope,
                response,
                status=STATUS_MALFORMED,
                quality_state=QUALITY_CONFLICTING,
                proof_status=proof_status,
                partial_reasons=(REASON_ENROLLMENT_MISMATCH,),
            )
        retained, dropped, dropped_ids = _retain_filtered_fields(
            query_responses, policy.BYOD_DEVICE_INFORMATION_ALLOWED
        )
        discarded_names |= dropped
        disallowed_id_count += dropped_ids
        if REASON_HARDWARE_WITHHELD not in reasons:
            reasons.append(REASON_HARDWARE_WITHHELD)
        if dropped_ids > 0:
            for r in (REASON_UNEXPECTED_HARDWARE, REASON_OUTSIDE_POLICY_IDENTIFIERS):
                if r not in reasons:
                    reasons.append(r)
        device_information = retained

    elif scope.command == "InstalledApplicationList":
        if scope.managed_apps_only is not True:
            return _reject_decision(
                scope,
                response,
                status=STATUS_DENIED,
                quality_state=QUALITY_UNKNOWN,
                proof_status=proof_status,
                partial_reasons=(REASON_MANAGED_APPS_ONLY,),
            )
        applications = response.get("InstalledApplicationList")
        if not isinstance(applications, list):
            return _reject_decision(
                scope,
                response,
                status=STATUS_MALFORMED,
                quality_state=QUALITY_UNKNOWN,
                proof_status=proof_status,
                partial_reasons=(REASON_MISSING_APP_LIST,),
            )
        if len(applications) > policy.MAX_APPLICATIONS:
            applications = applications[: policy.MAX_APPLICATIONS]
            reasons.append(REASON_APPLICATION_LIMIT)
        for index, item in enumerate(applications):
            if not isinstance(item, Mapping):
                return _reject_decision(
                    scope,
                    response,
                    status=STATUS_MALFORMED,
                    quality_state=QUALITY_UNKNOWN,
                    proof_status=proof_status,
                    partial_reasons=(f"{REASON_APPLICATION_ITEM}[{index}]",),
                )
            classification = _classify_app_item(item)
            if classification == "personal":
                personal_apps_count += 1
                discarded_names.add("InstalledApplicationList.personal_app_item")
                if REASON_PERSONAL_APPS_DISCARDED not in reasons:
                    reasons.append(REASON_PERSONAL_APPS_DISCARDED)
                continue
            if classification == "unverified":
                personal_apps_count += 1
                discarded_names.add("InstalledApplicationList.unverified_scope_item")
                if REASON_UNVERIFIED_APP_SCOPE not in reasons:
                    reasons.append(REASON_UNVERIFIED_APP_SCOPE)
                continue
            retained_app, dropped_app, dropped_ids = _retain_filtered_fields(
                item, policy.BYOD_INSTALLED_APP_ALLOWED
            )
            retained_app["IsManaged"] = True
            discarded_names |= dropped_app
            disallowed_id_count += dropped_ids
            if dropped_ids > 0 and REASON_OUTSIDE_POLICY_IDENTIFIERS not in reasons:
                reasons.append(REASON_OUTSIDE_POLICY_IDENTIFIERS)
            installed_applications.append(retained_app)

    else:  # SecurityInfo
        info = response.get("SecurityInfo")
        if not isinstance(info, Mapping):
            return _reject_decision(
                scope,
                response,
                status=STATUS_MALFORMED,
                quality_state=QUALITY_UNKNOWN,
                proof_status=proof_status,
                partial_reasons=(REASON_MISSING_SECURITY_INFO,),
            )
        retained_sec, dropped_sec, dropped_ids = _retain_filtered_fields(
            info, policy.BYOD_SECURITY_INFO_ALLOWED
        )
        discarded_names |= dropped_sec
        disallowed_id_count += dropped_ids
        if dropped_ids > 0 and REASON_OUTSIDE_POLICY_IDENTIFIERS not in reasons:
            reasons.append(REASON_OUTSIDE_POLICY_IDENTIFIERS)
        security_info = retained_sec

    status_value = STATUS_PARTIAL if reasons else STATUS_COMPLETE
    quality_state = QUALITY_PARTIAL if reasons else QUALITY_OBSERVED
    provisional = {
        "query_scope": {"tenant_id": scope.tenant_id, "device_id": scope.device_id},
        "device_information": device_information,
        "installed_applications": installed_applications,
        "security_info": security_info,
        "enrollment_identifiers": enrollment_identifiers,
    }
    user_data_fields = tuple(sorted(_user_data_paths(provisional)))
    unverified_fields = tuple(
        sorted(
            {
                "device_hardware_identifiers",
                "personal_applications",
                "whole_device_app_inventory",
                "platform_matrix_verification",
            }
        )
    )
    source_record_id = _source_record_id(scope, response)
    raw_sha = _canonical_sha256(response)
    sorted_discarded = tuple(sorted(discarded_names))
    sorted_reasons = tuple(reasons)
    apps_tuple = tuple(installed_applications)

    persisted = _build_persisted_record(
        scope=scope,
        status=status_value,
        quality_state=quality_state,
        partial_reasons=sorted_reasons,
        enrollment_identifiers=enrollment_identifiers,
        device_information=device_information,
        installed_applications=apps_tuple,
        security_info=security_info,
        discarded_field_names=sorted_discarded,
        discarded_personal_apps_count=personal_apps_count,
        discarded_device_identifiers_count=disallowed_id_count,
        user_data_fields=user_data_fields,
        unverified_fields=unverified_fields,
        source_record_id=source_record_id,
        raw_payload_sha256=raw_sha,
    )

    return ByodBoundaryDecision(
        scope=scope,
        status=status_value,
        quality_state=quality_state,
        persistence_allowed=True,
        storage_stage="pre_persistence_filtered",
        post_persistence_masking_used=False,
        enrollment_proof_status=proof_status,
        partial_reasons=sorted_reasons,
        device_information=device_information,
        installed_applications=apps_tuple,
        security_info=security_info,
        enrollment_identifiers=enrollment_identifiers,
        errors=(),
        discarded_field_names=sorted_discarded,
        discarded_personal_apps_count=personal_apps_count,
        discarded_device_identifiers_count=disallowed_id_count,
        user_data_fields=user_data_fields,
        unverified_fields=unverified_fields,
        source_record_id=source_record_id,
        raw_payload_sha256=raw_sha,
        persisted_record=persisted,
    )


def catalog_projection(decision: ByodBoundaryDecision) -> dict[str, Any]:
    """Return unlinked product/software catalog projection, never unit or personal data."""
    if not isinstance(decision, ByodBoundaryDecision):
        raise ByodContractError("decision must be a ByodBoundaryDecision")
    if not decision.persistence_allowed:
        return {
            "hardware_catalog": {},
            "software_catalog": {"operating_system": {}, "applications": []},
            "catalog_id": None,
            "match_confidence": None,
        }
    hardware = {
        k: decision.device_information[k]
        for k in ("ModelName", "Model", "ModelNumber", "ProductName", "IsAppleSilicon")
        if k in decision.device_information
    }
    operating_system = {
        k: decision.device_information[k]
        for k in (
            "OSVersion",
            "BuildVersion",
            "SupplementalBuildVersion",
            "SupplementalOSVersionExtra",
        )
        if k in decision.device_information
    }
    applications = [
        {
            k: app[k]
            for k in ("Identifier", "Name", "Version", "ShortVersion", "Source")
            if k in app
        }
        for app in decision.installed_applications
    ]
    projection = {
        "hardware_catalog": hardware,
        "software_catalog": {
            "operating_system": operating_system,
            "applications": applications,
        },
        "catalog_id": None,
        "match_confidence": None,
    }
    for path in _user_data_paths(
        {"hardware_catalog": hardware, "software_catalog": projection["software_catalog"]}
    ):
        raise ByodContractError(f"catalog projection would carry user_data field {path!r}")
    return projection


def verify_no_post_persistence_masking(
    persisted_record: Mapping[str, Any],
    forbidden_values: tuple[str, ...] = (),
) -> None:
    """Assert that a persisted record holds zero forbidden values and zero masked placeholders."""
    serialized = json.dumps(persisted_record, sort_keys=True)
    for forbidden in forbidden_values:
        if forbidden and forbidden in serialized:
            raise ByodContractError(
                f"out-of-policy value leaked into persistence: {forbidden!r}"
            )
    for marker in MASK_PLACEHOLDER_MARKERS:
        if marker in serialized:
            raise ByodContractError(
                f"post-persistence masking placeholder found in persisted record: {marker!r}"
            )

    def _walk_keys(node: Any) -> None:
        if isinstance(node, Mapping):
            for key, value in node.items():
                if (
                    key in policy.BYOD_DISALLOWED_DEVICE_IDENTIFIERS
                    or key in policy.BYOD_PERSONAL_APP_KEYS
                    or key in policy.BYOD_SENSITIVE_SECRETS
                ):
                    raise ByodContractError(
                        f"out-of-policy key {key!r} present in persisted record"
                    )
                _walk_keys(value)
        elif isinstance(node, (list, tuple)):
            for item in node:
                _walk_keys(item)

    _walk_keys(persisted_record)


class ByodInventoryStore:
    """Offline tenant-scoped user_data store enforcing BYOD pre-persistence and removal."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._removed_enrollments: set[tuple[str, str]] = set()
        self.removal_receipts: list[ByodRemovalReceipt] = []

    def ingest(
        self,
        response: Any,
        scope: ByodQueryScope,
        *,
        enrollment_proof: EnrollmentProof | None = None,
    ) -> ByodBoundaryDecision:
        """Evaluate boundary and store only management-scoped user_data if allowed."""
        if (
            enrollment_proof is not None
            and (scope.tenant_id, enrollment_proof.enrollment_id) in self._removed_enrollments
        ):
            return _reject_decision(
                scope,
                response,
                status=STATUS_DENIED,
                quality_state=QUALITY_UNKNOWN,
                proof_status="removed",
                partial_reasons=(REASON_REMOVED_ENROLLMENT,),
                extra_unverified=("unverified_enrollment_proof",),
            )

        decision = enforce_byod_privacy_boundary(
            response, scope, enrollment_proof=enrollment_proof
        )
        if decision.persistence_allowed and decision.persisted_record is not None:
            verify_no_post_persistence_masking(decision.persisted_record)
            enrollment_id = str(decision.enrollment_identifiers["EnrollmentID"])
            key = (scope.tenant_id, enrollment_id, scope.command)
            self._records[key] = dict(decision.persisted_record)
        return decision

    def apply_managed_removal(
        self,
        *,
        tenant_id: str,
        enrollment_id: str,
        event_type: str,
        removed_at: str,
        reason: str,
    ) -> ByodRemovalReceipt:
        """Purge stored management-scoped inventory upon enrollment removal."""
        if not _UUID.fullmatch(tenant_id):
            raise ByodContractError("tenant_id must be a lowercase UUID")
        if not isinstance(enrollment_id, str) or not enrollment_id.strip():
            raise ByodContractError("enrollment_id must be a non-empty string")
        _validate_utc_timestamp(removed_at, "removed_at")
        if event_type not in {
            "user_enrollment_removed",
            "management_profile_removed",
            "enrollment_revoked",
        }:
            raise ByodContractError(f"unsupported removal event_type {event_type!r}")

        self._removed_enrollments.add((tenant_id, enrollment_id))
        to_delete = [
            key
            for key in self._records
            if key[0] == tenant_id and key[1] == enrollment_id
        ]
        for key in to_delete:
            del self._records[key]

        remaining = len(self.records_for_enrollment(tenant_id, enrollment_id))
        receipt = ByodRemovalReceipt(
            tenant_id=tenant_id,
            enrollment_id=enrollment_id,
            event_type=event_type,
            removed_at=removed_at,
            reason=reason,
            purged_records_count=len(to_delete),
            persisted_inventory_count_after=remaining,
            personal_data_touched=False,
            whole_device_uninstall_inferred=False,
            zero_device_control_commands=True,
        )
        self.removal_receipts.append(receipt)
        return receipt

    def records_for_enrollment(
        self, tenant_id: str, enrollment_id: str
    ) -> tuple[dict[str, Any], ...]:
        """Return persisted user_data records strictly scoped to one tenant & enrollment."""
        return tuple(
            dict(rec)
            for (t_id, e_id, _cmd), rec in sorted(self._records.items())
            if t_id == tenant_id and e_id == enrollment_id
        )

    def records_for_tenant(self, tenant_id: str) -> tuple[dict[str, Any], ...]:
        """Return all persisted user_data records for a single tenant."""
        return tuple(
            dict(rec)
            for (t_id, _e_id, _cmd), rec in sorted(self._records.items())
            if t_id == tenant_id
        )


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic Apple BYOD fixture."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ByodContractError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ByodContractError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate synthetic BYOD fixture structure, pins, and required test categories."""
    if not isinstance(document, Mapping):
        raise ByodContractError("fixture must be an object")
    keys = set(document)
    if keys - FIXTURE_FIELDS:
        raise ByodContractError(f"unknown fixture fields: {sorted(keys - FIXTURE_FIELDS)}")
    if FIXTURE_FIELDS - keys:
        raise ByodContractError(f"missing fixture fields: {sorted(FIXTURE_FIELDS - keys)}")
    if document["synthetic"] is not True:
        raise ByodContractError("fixture must be labeled synthetic")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise ByodContractError("description must be a non-empty string")
    if document["work_item"] != "UAD-E11-WP09-T01":
        raise ByodContractError("work_item must be UAD-E11-WP09-T01")

    apple = document["apple_byod"]
    if not isinstance(apple, Mapping) or set(apple) != APPLE_BYOD_FIELDS:
        raise ByodContractError(f"apple_byod must have exactly {sorted(APPLE_BYOD_FIELDS)}")
    if apple["documentation_root"] != policy.APPLE_MDM_DOCUMENTATION_ROOT:
        raise ByodContractError("apple_byod.documentation_root does not match the pin")
    if apple["user_enrollment_guide"] != policy.USER_ENROLLMENT_GUIDE:
        raise ByodContractError("apple_byod.user_enrollment_guide does not match the pin")
    if apple["read_at"] != policy.DOCUMENTATION_READ_AT:
        raise ByodContractError("apple_byod.read_at does not match the pin")
    if list(apple["project_platforms"]) != sorted(policy.PROJECT_PLATFORMS):
        raise ByodContractError("apple_byod.project_platforms does not match the policy")
    if apple["platform_matrix_status"] != policy.PLATFORM_MATRIX_STATUS:
        raise ByodContractError("apple_byod.platform_matrix_status must stay not-yet-verified")

    scope_fields = {
        "tenant_id",
        "device_id",
        "enrollment_mode",
        "queried_at",
        "managed_apps_only",
        "pagination",
    }
    base_scope = document["base_scope"]
    if not isinstance(base_scope, Mapping) or set(base_scope) != scope_fields:
        raise ByodContractError(f"base_scope must have exactly {sorted(scope_fields)}")

    base_proof = document["base_proof"]
    if not isinstance(base_proof, Mapping):
        raise ByodContractError("base_proof must be an object")
    EnrollmentProof(**base_proof)

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise ByodContractError("cases must be a non-empty list")

    ids: set[str] = set()
    tags: set[str] = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        if not isinstance(raw, Mapping):
            raise ByodContractError(f"{where} must be an object")
        c_keys = set(raw)
        if CASE_FIELDS - c_keys:
            raise ByodContractError(f"{where} missing fields: {sorted(CASE_FIELDS - c_keys)}")
        if c_keys - CASE_FIELDS - CASE_OPTIONAL_FIELDS:
            raise ByodContractError(
                f"{where} unknown fields: {sorted(c_keys - CASE_FIELDS - CASE_OPTIONAL_FIELDS)}"
            )
        cid = raw["id"]
        if not isinstance(cid, str) or not _CASE_ID.fullmatch(cid):
            raise ByodContractError(f"{where}.id must be kebab-case")
        if cid in ids:
            raise ByodContractError(f"{where}.id is duplicated")
        ids.add(cid)
        if not isinstance(raw["scope"], Mapping) or (raw["scope"].keys() - scope_fields):
            raise ByodContractError(f"{where}.scope is invalid")
        expected = raw["expected"]
        if not isinstance(expected, Mapping) or set(expected) != EXPECTED_FIELDS:
            raise ByodContractError(
                f"{where}.expected must have exactly {sorted(EXPECTED_FIELDS)}"
            )
        if expected["status"] not in STATUSES:
            raise ByodContractError(f"{where}.expected.status is unknown")
        case_tags = raw["tags"]
        if (
            not isinstance(case_tags, list)
            or not case_tags
            or not all(isinstance(t, str) and t in TAGS for t in case_tags)
        ):
            raise ByodContractError(f"{where}.tags are invalid")
        tags.update(case_tags)

    scenarios = document["removal_scenarios"]
    if not isinstance(scenarios, Mapping) or not scenarios:
        raise ByodContractError("removal_scenarios must be a non-empty object")

    if REQUIRED_TAGS - tags:
        raise ByodContractError(
            f"missing required replay categories: {sorted(REQUIRED_TAGS - tags)}"
        )
    return document


def render_byod_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the BYOD replay cases as Markdown."""
    lines = [
        "| case | command | proof_status | status | persisted |",
        "|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        exp = case["expected"]
        lines.append(
            f"| `{case['id']}` | {case['command']} | "
            f"{exp['enrollment_proof_status']} | {exp['status']} | "
            f"{str(exp['persistence_allowed']).lower()} |"
        )
    return "\n".join(lines)
