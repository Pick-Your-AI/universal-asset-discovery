"""Tenant-scoped bounded export with warnings and field selection (E15-16, UAD-E15-WP16-T01, #1149).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/export/download/`` so full-repo pytest runs never collide.

Provides the dashboard download-export model on the private user/device plane
(``user_data``):

- **Tenant-scoped fail-closed access**: tenant context comes strictly from the
  authenticated shell session, never from URL query parameters or client
  overrides; ``interactive_user`` principal, active membership,
  ``privacy:export`` scope, and role/purpose rules are verified at both request
  and download/generation time;
- **Actor scope & visibility**: ``member`` principals export only devices they
  are associated with and their own/device-level records (never other
  principals' records on shared devices), while ``admin``/``owner``/``operator``
  follow role-purpose boundaries; collector principals are always denied;
- **Field selection & restricted-field masking**: selectable fields are
  strictly allowlisted; restricted fields (``serial_number``, ``unit_serial``,
  ``mac_address``, ``ip_address``, ``local_username``, ``email``, ``hostname``,
  ``device_uuid``, ``udid``, ``enrollment_id``, ``account_id``) are masked
  with ``[MASKED]`` and flagged with an explicit ``restricted_fields_masked``
  warning; raw payloads and credential keys are never selectable and are
  stripped from exported records (``raw_returned: false``);
- **Spreadsheet formula injection defense (CWE-1236)**: any string cell whose
  value (or trimmed leading-whitespace value) begins with ``=``, ``+``, ``-``,
  ``@``, ``\\t``, ``\\r``, or ``\\n`` is neutralized with a leading ``'``
  before CSV serialization and recorded in ``formula_cells_neutralized`` and
  explicit warnings;
- **Bounded export & size caps**: enforces both row cap (``HARD_ROW_CAP=10000``,
  default ``500``) and byte cap (``HARD_BYTE_CAP=5242880``, default ``262144``);
  truncated exports stay within bounds, emit explicit truncation warnings and
  omission counts, and retain any pagination cursor strictly in shell memory;
- **Revoked/invalidated/expired exports**: revoked or invalidated export jobs,
  expired export jobs, and memberships revoked between request and download
  fail closed with zero exported rows or bytes; cross-tenant export lookups
  return the same not-found boundary as missing jobs;
- **Receipt provenance & integrity**: every authorized export carries
  ``receipt_provenance`` with per-source lineage (``source_id``,
  ``source_record_id``, ``observed_at``/``ingested_at`` UTC ``Z``,
  ``collector_version``, ``schema_version``, ``payload_sha256``,
  ``confidence_tier``, ``verification_state``), explicit omissions and warnings,
  ``audit_correlation_id``, ``body_sha256``, and ``manifest_sha256``;
- **WCAG 2.2 AA & passive-only boundary**: landmarks, skip link, polite/assertive
  live regions, keyboard navigation, 44 px targets, 640/1024 px breakpoints,
  non-color-only warning badges, and zero collector/compute execution.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
import csv
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode

ROOT = Path(__file__).resolve().parents[3]
_PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(_PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from services.api.architecture.contracts import (  # noqa: E402
    ContractValidationError,
    ERROR_CATALOG,
    Plane,
    validate_tenant_id,
)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from uad_confidence.confidence_model import (  # noqa: E402
    TIERS as CONFIDENCE_TIERS,
    VERIFICATION_STATE_BY_TIER,
)

CONTRACT_VERSION = "1.0.0"
ROUTE_PATH = "/privacy/exports"
PAGE_TITLE = "Bounded tenant export"
PAGE_HEADING_ID = "export-download-heading"
MAIN_LANDMARK = "main-content"
PLANE = Plane.PRIVATE_USER_DEVICE
COLLECTION = "user_data"
REQUIRED_SCOPE = "privacy:export"
SLOW_THRESHOLD_MS = 1500

DEFAULT_MAX_ROWS = 500
HARD_ROW_CAP = 10000
DEFAULT_MAX_BYTES = 262144
HARD_BYTE_CAP = 5242880
MIN_BYTE_CAP = 64
MAX_SELECTED_FIELDS = 24
MAX_QUERY_VALUE_LENGTH = 256

MASK_VALUE = "[MASKED]"

EXPORT_FORMATS = frozenset({"csv", "json"})
EXPORT_DATASETS = frozenset({"devices", "observations", "installations"})
ACTOR_ROLES = frozenset({"owner", "admin", "operator", "member"})
PRINCIPAL_KINDS = frozenset({"interactive_user", "collector_service"})
MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})
EXPORT_STATES = frozenset(
    {"pending", "ready", "completed", "revoked", "invalidated", "expired", "failed_access_revoked"}
)

PURPOSE_ALLOWED_ROLES: dict[str, frozenset[str]] = {
    "inventory_view": frozenset({"owner", "admin", "operator", "member"}),
    "troubleshooting": frozenset({"owner", "admin", "operator"}),
    "asset_audit": frozenset({"owner", "admin"}),
    "account_support": frozenset({"owner", "member"}),
}

MIN_INSTANT = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_INSTANT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
_EXPLICIT_INSTANT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$"
)
_FORMULA_TRIGGER_CHARS = frozenset({"=", "+", "-", "@", "\t", "\r", "\n"})
_OPAQUE_HANDLE_RE = re.compile(
    r"\b(?:dev|tnt|unit|usr|enr|inst|obs|exp)_[0-9a-f]{8,}\b", re.IGNORECASE
)
_PRIVATE_VALUE_PREFIX_RE = re.compile(
    r"(?i)(?:serial|tenant|device|unit|udid|enrollment|email|token|secret|credential|mac|hostname|ip|raw_payload|raw_value|export_id)\s*[:=]"
)
_PRIVATE_KEY_TOKENS = (
    "tenant",
    "device",
    "unit",
    "serial",
    "udid",
    "hostname",
    "enrollment",
    "email",
    "token",
    "secret",
    "credential",
    "cursor",
    "exportid",
    "receiptid",
    "rawpayload",
    "rawvalue",
    "rawexcerpt",
    "mac",
    "ipaddr",
    "username",
    "account",
    "password",
    "apikey",
    "authorization",
)

FORBIDDEN_RAW_AND_CREDENTIAL_FIELDS = frozenset(
    {
        "raw_payload",
        "raw_value",
        "raw_excerpt",
        "raw_blob",
        "raw_body",
        "raw_bytes",
        "payload_bytes",
        "ciphertext",
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "id_token",
        "token",
        "credential",
        "private_key",
        "authorization",
        "session_id",
        "tenant_id",
    }
)
_CREDENTIAL_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|credential|private[_-]?key|authorization|session[_-]?id)"
)
_RAW_PAYLOAD_KEYS = frozenset(
    {"raw_payload", "raw_value", "raw_excerpt", "raw_blob", "raw_body", "raw_bytes", "payload_bytes", "ciphertext"}
)

ALLOWED_URL_QUERY_KEYS = frozenset({"dataset", "format", "fields", "max_rows"})

DENIED_HTTP_STATUSES = frozenset({401, 402, 403})
DEFAULT_STATUS_CODE = {
    400: "UAD_REQ_INVALID_FORMAT",
    401: "UAD_AUTH_UNAUTHENTICATED",
    403: "UAD_AUTH_FORBIDDEN",
    404: "UAD_RESOURCE_NOT_FOUND",
    410: "UAD_RESOURCE_NOT_FOUND",
    429: "UAD_RATE_LIMITED",
    500: "UAD_INTERNAL",
    503: "UAD_DEPENDENCY_UNAVAILABLE",
}
DENIAL_MESSAGES = {
    "membership_revoked": "Export access was revoked for this tenant session.",
    "membership_expired": "Export access has expired for this tenant session.",
    "membership_missing": "Exports are unavailable for this session.",
    "tenant_mismatch": "Exports are unavailable for this session.",
    "tenant_override_rejected": "Client tenant overrides are not permitted for exports.",
    "missing_scope": "You do not have permission to download tenant exports.",
    "collector_principal_forbidden": "Collector principals are not permitted to access tenant exports.",
    "purpose_not_allowed_for_role": "Your role is not permitted to export with this purpose.",
    "export_revoked": "This export was revoked and can no longer be downloaded.",
    "export_invalidated": "This export was invalidated by a privacy deletion and can no longer be downloaded.",
    "export_expired": "This export has expired and can no longer be downloaded.",
    "export_access_revoked": "Export access was revoked before download.",
    "export_not_found": "The requested export was not found.",
}

WARNING_SPEC: dict[str, dict[str, str]] = {
    "restricted_fields_masked": {
        "severity": "notice",
        "label": "Notice: Restricted fields masked",
        "icon": "mask-shield",
        "description": "Restricted identity, network, or personal fields were replaced with [MASKED].",
    },
    "formula_values_neutralized": {
        "severity": "warning",
        "label": "Warning: Spreadsheet formulas neutralized",
        "icon": "formula-guard",
        "description": "Values starting with =, +, -, @, tab, or carriage return were prefixed with ' to prevent spreadsheet formula evaluation.",
    },
    "truncated_at_row_cap": {
        "severity": "warning",
        "label": "Warning: Row cap reached",
        "icon": "bound-cap",
        "description": "Export output reached the maximum row bound; additional records were omitted.",
    },
    "truncated_at_byte_cap": {
        "severity": "warning",
        "label": "Warning: Size cap reached",
        "icon": "size-cap",
        "description": "Export output reached the byte size cap; additional records were omitted.",
    },
    "unverified_records_included": {
        "severity": "notice",
        "label": "Notice: Unverified claims present",
        "icon": "unverified-badge",
        "description": "One or more exported records carry unverified or unknown confidence tiers.",
    },
    "other_principal_records_omitted": {
        "severity": "notice",
        "label": "Notice: Other principal records omitted",
        "icon": "scope-filter",
        "description": "Records belonging to other principals or non-associated devices were excluded for this actor scope.",
    },
    "retention_tombstones_omitted": {
        "severity": "notice",
        "label": "Notice: Retention tombstones omitted",
        "icon": "retention-tombstone",
        "description": "Records covered by retention tombstones were excluded while preserving provenance counts.",
    },
    "raw_and_credentials_stripped": {
        "severity": "notice",
        "label": "Notice: Raw payloads and credentials stripped",
        "icon": "digest-only",
        "description": "Raw payloads and credential attributes were stripped; only SHA-256 digests and lineage remain.",
    },
}


class ExportContractError(ValueError):
    """Base error for E15-16 bounded export contract violations."""

    def __init__(self, code: str, message: str, *, http_status: int = 400) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.http_status = http_status


class ExportValidationError(ExportContractError):
    """Raised when export parameters, fields, bounds, or URLs fail validation."""


class ExportSecurityError(ExportContractError):
    """Raised when tenant isolation, actor scope, or export revocation fails closed."""


@dataclass(frozen=True)
class ExportFieldSpec:
    """Metadata and sensitivity classification for one selectable export field."""

    name: str
    label: str
    classification: str
    datasets: frozenset[str]
    restricted: bool
    default_selected: bool


FIELD_CATALOG: tuple[ExportFieldSpec, ...] = (
    ExportFieldSpec("selection_key", "Device handle", "core", frozenset({"devices", "observations", "installations"}), False, True),
    ExportFieldSpec("display_name", "Display name", "core", frozenset({"devices", "installations"}), False, True),
    ExportFieldSpec("platform", "Platform", "core", frozenset({"devices", "installations"}), False, True),
    ExportFieldSpec("os_version", "OS version", "inventory", frozenset({"devices"}), False, False),
    ExportFieldSpec("vendor", "Vendor", "inventory", frozenset({"devices", "installations"}), False, False),
    ExportFieldSpec("model", "Model", "inventory", frozenset({"devices"}), False, False),
    ExportFieldSpec("board_revision", "Board revision", "inventory", frozenset({"devices"}), False, False),
    ExportFieldSpec("status", "Status", "core", frozenset({"devices", "observations"}), False, True),
    ExportFieldSpec("management", "Management", "inventory", frozenset({"devices"}), False, False),
    ExportFieldSpec("last_seen_at", "Last seen", "core", frozenset({"devices"}), False, False),
    ExportFieldSpec("observation_id", "Observation ID", "core", frozenset({"observations"}), False, True),
    ExportFieldSpec("category", "Category", "inventory", frozenset({"observations"}), False, True),
    ExportFieldSpec("normalized_value", "Normalized value", "inventory", frozenset({"observations"}), False, True),
    ExportFieldSpec("software_name", "Software name", "inventory", frozenset({"installations"}), False, True),
    ExportFieldSpec("software_version", "Software version", "inventory", frozenset({"installations"}), False, True),
    ExportFieldSpec("package_type", "Package type", "inventory", frozenset({"installations"}), False, False),
    ExportFieldSpec("profile_kind", "Profile kind", "inventory", frozenset({"installations"}), False, False),
    ExportFieldSpec("notes", "Notes", "inventory", frozenset({"devices", "observations", "installations"}), False, False),
    ExportFieldSpec("source_id", "Source ID", "provenance", frozenset({"devices", "observations", "installations"}), False, True),
    ExportFieldSpec("source_record_id", "Source record ID", "provenance", frozenset({"devices", "observations", "installations"}), False, True),
    ExportFieldSpec("observed_at", "Observed at", "provenance", frozenset({"devices", "observations", "installations"}), False, True),
    ExportFieldSpec("ingested_at", "Ingested at", "provenance", frozenset({"devices", "observations", "installations"}), False, True),
    ExportFieldSpec("collector_version", "Collector version", "provenance", frozenset({"devices", "observations", "installations"}), False, False),
    ExportFieldSpec("schema_version", "Schema version", "provenance", frozenset({"devices", "observations", "installations"}), False, False),
    ExportFieldSpec("payload_sha256", "Payload SHA-256", "provenance", frozenset({"devices", "observations", "installations"}), False, True),
    ExportFieldSpec("confidence_tier", "Confidence tier", "provenance", frozenset({"devices", "observations", "installations"}), False, True),
    ExportFieldSpec("verification_state", "Verification state", "provenance", frozenset({"devices", "observations", "installations"}), False, True),
    ExportFieldSpec("catalog_id", "Catalog ID", "provenance", frozenset({"devices", "observations", "installations"}), False, False),
    ExportFieldSpec("match_confidence", "Match confidence", "provenance", frozenset({"devices", "observations", "installations"}), False, False),
    ExportFieldSpec("serial_number", "Serial number", "unit_identifier", frozenset({"devices", "observations"}), True, False),
    ExportFieldSpec("unit_serial", "Unit serial", "unit_identifier", frozenset({"devices", "observations"}), True, False),
    ExportFieldSpec("device_uuid", "Device UUID", "unit_identifier", frozenset({"devices", "observations", "installations"}), True, False),
    ExportFieldSpec("udid", "UDID", "unit_identifier", frozenset({"devices"}), True, False),
    ExportFieldSpec("enrollment_id", "Enrollment ID", "unit_identifier", frozenset({"devices"}), True, False),
    ExportFieldSpec("hostname", "Hostname", "network", frozenset({"devices", "observations"}), True, False),
    ExportFieldSpec("ip_address", "IP address", "network", frozenset({"devices", "observations"}), True, False),
    ExportFieldSpec("mac_address", "MAC address", "network", frozenset({"devices", "observations"}), True, False),
    ExportFieldSpec("local_username", "Local username", "personal", frozenset({"devices", "installations"}), True, False),
    ExportFieldSpec("email", "Email", "personal", frozenset({"devices", "installations"}), True, False),
    ExportFieldSpec("account_id", "Account ID", "personal", frozenset({"devices", "observations", "installations"}), True, False),
)
FIELD_BY_NAME: dict[str, ExportFieldSpec] = {spec.name: spec for spec in FIELD_CATALOG}
RESTRICTED_FIELD_NAMES: frozenset[str] = frozenset(
    spec.name for spec in FIELD_CATALOG if spec.restricted
)


@dataclass(frozen=True)
class ActorScope:
    """Verified actor identity, tenant binding, role, and permission scopes."""

    tenant_id: str
    account_id: str
    role: str
    scopes: frozenset[str]
    membership_status: str = "active"
    membership_tenant_id: str | None = None
    principal_kind: str = "interactive_user"
    purpose: str = "inventory_view"

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "ActorScope":
        if not isinstance(raw, Mapping):
            raise ExportSecurityError("invalid_actor_scope", "actor scope must be a mapping", http_status=403)
        tenant_id = _require_valid_tenant(raw.get("tenant_id"), code="tenant_context_invalid")
        account_id = str(raw.get("account_id") or "").strip()
        if not account_id:
            raise ExportSecurityError("invalid_actor_scope", "account_id is required", http_status=403)
        role = str(raw.get("role") or "member").strip()
        if role not in ACTOR_ROLES:
            raise ExportSecurityError("invalid_actor_role", "unsupported actor role", http_status=403)
        principal_kind = str(raw.get("principal_kind") or "interactive_user").strip()
        if principal_kind not in PRINCIPAL_KINDS:
            raise ExportSecurityError("invalid_principal_kind", "unsupported principal kind", http_status=403)
        membership = raw.get("membership")
        if isinstance(membership, Mapping):
            m_status = str(membership.get("status") or "missing").strip()
            m_tenant = membership.get("tenant_id")
        else:
            m_status = str(raw.get("membership_status") or "missing").strip()
            m_tenant = raw.get("membership_tenant_id")
        scopes_raw = raw.get("scopes") or ()
        scopes = frozenset(str(s) for s in scopes_raw)
        purpose = str(raw.get("purpose") or "inventory_view").strip()
        return cls(
            tenant_id=tenant_id,
            account_id=account_id,
            role=role,
            scopes=scopes,
            membership_status=m_status,
            membership_tenant_id=str(m_tenant) if m_tenant is not None else None,
            principal_kind=principal_kind,
            purpose=purpose,
        )


@dataclass(frozen=True)
class AccessDecision:
    """Fail-closed authorization decision for export views and downloads."""

    allowed: bool
    code: str | None
    http_status: int
    message: str
    aria: dict[str, Any]


@dataclass(frozen=True)
class ExportQueryState:
    """URL-safe, non-private export configuration state."""

    dataset: str = "devices"
    export_format: str = "csv"
    fields: tuple[str, ...] = ()
    max_rows: int = DEFAULT_MAX_ROWS

    def to_query(self) -> str:
        pairs: list[tuple[str, str]] = [
            ("dataset", self.dataset),
            ("format", self.export_format),
        ]
        if self.fields:
            pairs.append(("fields", ",".join(self.fields)))
        if self.max_rows != DEFAULT_MAX_ROWS:
            pairs.append(("max_rows", str(self.max_rows)))
        pairs.sort(key=lambda item: item[0])
        return urlencode(pairs, quote_via=quote)

    def to_url(self) -> str:
        query = self.to_query()
        return f"{ROUTE_PATH}?{query}" if query else ROUTE_PATH


@dataclass(frozen=True)
class ExportJob:
    """Tenant-bound export job with lifecycle state."""

    export_id: str
    tenant_id: str
    requested_by: str
    actor_role: str
    purpose: str
    dataset: str
    export_format: str
    selected_fields: tuple[str, ...]
    max_rows: int
    max_bytes: int
    requested_at: str
    expires_at: str
    state: str = "ready"
    revoked_reason: str | None = None
    revoked_at: str | None = None
    record_ids: tuple[str, ...] = ()


def _require_valid_tenant(value: object, *, code: str = "tenant_context_invalid") -> str:
    if value is None or not isinstance(value, str):
        raise ExportSecurityError(code, "tenant_id is required and must be a UUID", http_status=403)
    try:
        return validate_tenant_id(value)
    except ContractValidationError as exc:
        raise ExportSecurityError(code, "tenant_id is invalid", http_status=403) from exc


def normalize_utc_instant(value: object, *, field_name: str = "timestamp") -> str:
    """Normalize an explicit-offset ISO-8601 instant to UTC ``Z``; fail closed on naive inputs."""
    if not isinstance(value, str) or not _EXPLICIT_INSTANT_RE.fullmatch(value.strip()):
        raise ExportValidationError(
            "invalid_timestamp", f"{field_name} must be an ISO-8601 timestamp with explicit UTC offset"
        )
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ExportValidationError("invalid_timestamp", f"{field_name} is not a valid instant") from exc
    if dt.tzinfo is None:
        raise ExportValidationError("invalid_timestamp", f"{field_name} must include a timezone offset")
    utc_dt = dt.astimezone(timezone.utc)
    if utc_dt < MIN_INSTANT or utc_dt > MAX_INSTANT:
        raise ExportValidationError("invalid_timestamp", f"{field_name} is out of bounds")
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize a JSON structure canonically for deterministic SHA-256 digests."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_prefixed(value: Any) -> str:
    """Return ``sha256:<hex>`` of canonical JSON serialization."""
    return "sha256:" + hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def is_formula_like(value: object) -> bool:
    """Return True if a string value could be evaluated as a spreadsheet formula."""
    if not isinstance(value, str) or not value:
        return False
    if value[0] in _FORMULA_TRIGGER_CHARS:
        return True
    stripped = value.lstrip(" \t\r\n")
    if stripped and stripped[0] in _FORMULA_TRIGGER_CHARS:
        return True
    for line in value.splitlines()[1:]:
        line_stripped = line.lstrip(" \t")
        if line_stripped and line_stripped[0] in _FORMULA_TRIGGER_CHARS:
            return True
    return False


def neutralize_spreadsheet_value(value: Any) -> tuple[Any, bool]:
    """Neutralize spreadsheet formula-like string values (OWASP CWE-1236).

    Returns ``(safe_value, was_neutralized)``. Non-string scalar values (ints,
    floats, bools, None) are returned unchanged.
    """
    if not isinstance(value, str):
        return value, False
    if not is_formula_like(value):
        return value, False
    lines = value.splitlines()
    if len(lines) <= 1:
        return "'" + value, True
    safe_lines = []
    for idx, line in enumerate(lines):
        if idx == 0:
            safe_lines.append("'" + line)
        elif line.lstrip(" \t")[:1] in _FORMULA_TRIGGER_CHARS:
            safe_lines.append("'" + line)
        else:
            safe_lines.append(line)
    return "\n".join(safe_lines), True


def _looks_private_key_name(key: str) -> bool:
    normalized = shell_security.normalize_key(key)
    if normalized in shell_security.FORBIDDEN_PRIVATE_KEYS:
        return True
    return any(tok in normalized for tok in _PRIVATE_KEY_TOKENS)


def _check_nonprivate_url_value(key: str, value: str) -> None:
    if not value:
        raise ExportValidationError("empty_query_value", f"{key} must not be empty")
    if len(value) > MAX_QUERY_VALUE_LENGTH:
        raise ExportValidationError("query_value_too_long", f"{key} exceeds max length")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ExportValidationError("invalid_query_value", f"{key} contains control characters")
    if shell_security.private_value_kind(value) is not None:
        raise ExportSecurityError("private_value_in_url", f"{key} contains a private identifier")
    if _OPAQUE_HANDLE_RE.search(value) or _PRIVATE_VALUE_PREFIX_RE.search(value):
        raise ExportSecurityError("private_value_in_url", f"{key} contains a private handle or token")


def default_fields_for_dataset(dataset: str) -> tuple[str, ...]:
    """Return the default non-restricted fields for an export dataset."""
    if dataset not in EXPORT_DATASETS:
        raise ExportValidationError("invalid_dataset", f"unsupported dataset {dataset!r}")
    return tuple(
        spec.name
        for spec in FIELD_CATALOG
        if dataset in spec.datasets and spec.default_selected and not spec.restricted
    )


def validate_field_selection(dataset: str, selected_fields: Sequence[str] | None) -> tuple[str, ...]:
    """Validate selected export fields fail-closed against the dataset allowlist."""
    if dataset not in EXPORT_DATASETS:
        raise ExportValidationError("invalid_dataset", f"unsupported dataset {dataset!r}")
    if selected_fields is None:
        return default_fields_for_dataset(dataset)
    if isinstance(selected_fields, str) or not isinstance(selected_fields, Sequence):
        raise ExportValidationError("invalid_field_selection", "selected_fields must be a sequence of field names")
    if len(selected_fields) == 0:
        raise ExportValidationError("empty_field_selection", "at least one export field must be selected")
    if len(selected_fields) > MAX_SELECTED_FIELDS:
        raise ExportValidationError(
            "too_many_fields", f"selected_fields exceeds cap of {MAX_SELECTED_FIELDS}"
        )
    seen: set[str] = set()
    validated: list[str] = []
    for raw_name in selected_fields:
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ExportValidationError("invalid_field_selection", "field name must be a non-empty string")
        name = raw_name.strip()
        if name in seen:
            raise ExportValidationError("duplicate_field_selection", f"duplicate field {name!r}")
        normalized = shell_security.normalize_key(name)
        if (
            name in FORBIDDEN_RAW_AND_CREDENTIAL_FIELDS
            or _CREDENTIAL_KEY_RE.search(name)
            or normalized in {"rawpayload", "rawvalue", "rawexcerpt", "tenantid"}
        ):
            raise ExportSecurityError(
                "forbidden_field_selection",
                f"field {name!r} is restricted raw/credential/tenant state and cannot be selected",
            )
        spec = FIELD_BY_NAME.get(name)
        if spec is None:
            raise ExportValidationError("unknown_field", f"field {name!r} is not allowlisted")
        if dataset not in spec.datasets:
            raise ExportValidationError(
                "field_not_in_dataset", f"field {name!r} is not supported for dataset {dataset!r}"
            )
        seen.add(name)
        validated.append(name)
    return tuple(validated)


def validate_export_bounds(
    *,
    max_rows: int | None = None,
    max_bytes: int | None = None,
) -> tuple[int, int]:
    """Validate bounded export row and byte caps fail-closed."""
    resolved_rows = DEFAULT_MAX_ROWS if max_rows is None else max_rows
    resolved_bytes = DEFAULT_MAX_BYTES if max_bytes is None else max_bytes
    if isinstance(resolved_rows, bool) or not isinstance(resolved_rows, int) or resolved_rows <= 0:
        raise ExportValidationError("export_bound_exceeded", "max_rows must be a positive integer")
    if resolved_rows > HARD_ROW_CAP:
        raise ExportValidationError(
            "export_bound_exceeded", f"max_rows exceeds hard cap of {HARD_ROW_CAP}"
        )
    if isinstance(resolved_bytes, bool) or not isinstance(resolved_bytes, int) or resolved_bytes < MIN_BYTE_CAP:
        raise ExportValidationError(
            "export_bound_exceeded", f"max_bytes must be an integer >= {MIN_BYTE_CAP}"
        )
    if resolved_bytes > HARD_BYTE_CAP:
        raise ExportValidationError(
            "export_bound_exceeded", f"max_bytes exceeds hard cap of {HARD_BYTE_CAP}"
        )
    return resolved_rows, resolved_bytes


def parse_export_url(url: str | None) -> ExportQueryState:
    """Parse and validate a URL-safe ``/privacy/exports`` query state."""
    if url is None or url == "":
        return ExportQueryState()
    if (
        not isinstance(url, str)
        or not url.startswith("/")
        or "://" in url
        or "#" in url
        or any(ch.isspace() for ch in url)
    ):
        raise ExportSecurityError("invalid_path", "export URL must be an absolute path without whitespace or fragment")
    base, _, query = url.partition("?")
    if any(seg in {".", ".."} for seg in base.split("/")):
        raise ExportSecurityError("path_traversal_rejected", "path traversal is not allowed")
    normalized_base = base.rstrip("/") or "/"
    if normalized_base != ROUTE_PATH:
        raise ExportValidationError("unknown_route", f"unexpected route {normalized_base!r}; expected {ROUTE_PATH}")
    if not query:
        return ExportQueryState()

    values: dict[str, str] = {}
    for key, value in parse_qsl(query, keep_blank_values=True, strict_parsing=False):
        if key in values:
            raise ExportValidationError("duplicate_query_key", f"duplicate query key {key!r}")
        if _looks_private_key_name(key):
            raise ExportSecurityError("private_key_forbidden", f"private key {key!r} is forbidden in export URLs")
        if key not in ALLOWED_URL_QUERY_KEYS:
            raise ExportValidationError("unknown_query_key", f"unsupported query key {key!r}")
        _check_nonprivate_url_value(key, value)
        values[key] = value

    dataset = values.get("dataset", "devices")
    if dataset not in EXPORT_DATASETS:
        raise ExportValidationError("invalid_dataset", f"unsupported dataset {dataset!r}")
    export_format = values.get("format", "csv")
    if export_format not in EXPORT_FORMATS:
        raise ExportValidationError("invalid_format", f"unsupported export format {export_format!r}")

    fields: tuple[str, ...] = ()
    if "fields" in values:
        raw_fields = [part.strip() for part in values["fields"].split(",")]
        fields = validate_field_selection(dataset, raw_fields)

    max_rows = DEFAULT_MAX_ROWS
    if "max_rows" in values:
        if not values["max_rows"].isdigit():
            raise ExportValidationError("export_bound_exceeded", "max_rows must be an integer")
        max_rows, _ = validate_export_bounds(max_rows=int(values["max_rows"]), max_bytes=DEFAULT_MAX_BYTES)

    return ExportQueryState(
        dataset=dataset,
        export_format=export_format,
        fields=fields,
        max_rows=max_rows,
    )


def evaluate_actor_access(
    actor: ActorScope,
    *,
    client_tenant_id: str | None = None,
    purpose: str | None = None,
) -> AccessDecision:
    """Evaluate fail-closed actor scope for private tenant export access."""
    if client_tenant_id is not None and client_tenant_id != actor.tenant_id:
        return _denied_decision("tenant_override_rejected", http_status=403)
    if actor.principal_kind != "interactive_user":
        return _denied_decision("collector_principal_forbidden", http_status=403)
    if actor.membership_status == "revoked":
        return _denied_decision("membership_revoked", http_status=403)
    if actor.membership_status == "expired":
        return _denied_decision("membership_expired", http_status=403)
    if actor.membership_status != "active":
        return _denied_decision("membership_missing", http_status=403)
    if actor.membership_tenant_id is not None and actor.membership_tenant_id != actor.tenant_id:
        return _denied_decision("tenant_mismatch", http_status=403)
    if REQUIRED_SCOPE not in actor.scopes:
        return _denied_decision("missing_scope", http_status=403)
    effective_purpose = purpose if purpose is not None else actor.purpose
    allowed_roles = PURPOSE_ALLOWED_ROLES.get(effective_purpose)
    if allowed_roles is None or actor.role not in allowed_roles:
        return _denied_decision("purpose_not_allowed_for_role", http_status=403)

    announcement = shell_a11y.announce("ready")
    return AccessDecision(
        allowed=True,
        code=None,
        http_status=200,
        message="Export access authorized.",
        aria={
            "role": announcement["role"],
            "aria_live": announcement["aria_live"],
            "aria_atomic": True,
            "message": "Export access authorized.",
            "focus": announcement["focus"],
        },
    )


def _denied_decision(code: str, *, http_status: int = 403) -> AccessDecision:
    message = DENIAL_MESSAGES.get(code, "Access denied.")
    announcement = shell_a11y.announce("denied")
    return AccessDecision(
        allowed=False,
        code=code,
        http_status=http_status,
        message=message,
        aria={
            "role": announcement["role"],
            "aria_live": announcement["aria_live"],
            "aria_atomic": True,
            "message": message,
            "focus": announcement["focus"],
        },
    )


def _is_record_visible_to_actor(record: Mapping[str, Any], actor: ActorScope) -> tuple[bool, str | None]:
    """Return ``(visible, omission_reason)`` for a tenant-scoped record."""
    if actor.role == "member":
        associated = set(str(x) for x in (record.get("associated_account_ids") or ()))
        owner_subject = record.get("owner_subject_id")
        principal_id = record.get("principal_id")
        if associated and actor.account_id not in associated:
            return False, "devices_not_visible_to_requester"
        if principal_id is not None and principal_id != actor.account_id:
            return False, "other_principal_records"
        if not associated and owner_subject is not None and owner_subject != actor.account_id:
            return False, "other_principal_records"
        if not associated and owner_subject is None and principal_id is None:
            # No association, owner or principal: nothing ties the record to this member,
            # so fail closed rather than export it.
            return False, "devices_not_visible_to_requester"
    return True, None


def _strip_forbidden_fields(record: Mapping[str, Any]) -> tuple[dict[str, Any], list[str], bool]:
    """Strip credentials and raw payloads from an input record; never retain raw values."""
    withheld: list[str] = []
    saw_raw = False
    cleaned: dict[str, Any] = {}
    for key, val in record.items():
        norm = shell_security.normalize_key(key)
        if key in _RAW_PAYLOAD_KEYS or norm in {"rawpayload", "rawvalue", "rawexcerpt", "rawblob", "ciphertext", "payloadbytes"}:
            withheld.append(str(key))
            saw_raw = True
            continue
        if _CREDENTIAL_KEY_RE.search(str(key)) or norm in {
            "password", "passwd", "secret", "token", "apikey", "credential", "privatekey", "authorization", "sessionid"
        }:
            withheld.append(str(key))
            continue
        cleaned[key] = copy.deepcopy(val)
    return cleaned, sorted(set(withheld)), saw_raw


def _project_and_mask_row(
    record: Mapping[str, Any],
    selected_fields: tuple[str, ...],
) -> tuple[dict[str, Any], list[str], int]:
    """Project selected fields, mask restricted fields, and neutralize formulas."""
    row: dict[str, Any] = {}
    masked: list[str] = []
    formula_count = 0

    for field_name in selected_fields:
        spec = FIELD_BY_NAME[field_name]
        raw_val = record.get(field_name)
        if spec.restricted:
            row[field_name] = MASK_VALUE
            masked.append(field_name)
            continue

        if field_name in {"observed_at", "ingested_at", "last_seen_at"}:
            if raw_val is None:
                row[field_name] = None
            else:
                row[field_name] = normalize_utc_instant(raw_val, field_name=field_name)
            continue

        if field_name == "confidence_tier":
            tier = raw_val if raw_val in CONFIDENCE_TIERS else "unknown"
            row[field_name] = tier
            continue

        if field_name == "verification_state":
            tier = record.get("confidence_tier")
            tier_norm = tier if tier in CONFIDENCE_TIERS else "unknown"
            row[field_name] = VERIFICATION_STATE_BY_TIER[tier_norm]
            continue

        if isinstance(raw_val, str):
            safe_val, was_formula = neutralize_spreadsheet_value(raw_val)
            if was_formula:
                formula_count += 1
            row[field_name] = safe_val
        else:
            row[field_name] = copy.deepcopy(raw_val)

    return row, sorted(set(masked)), formula_count


def _build_source_receipt(record: Mapping[str, Any]) -> dict[str, Any]:
    """Extract preserved source lineage and verification metadata for receipt provenance."""
    observed_raw = record.get("observed_at")
    observed_utc = normalize_utc_instant(observed_raw, field_name="observed_at") if observed_raw is not None else None
    ingested_raw = record.get("ingested_at")
    ingested_utc = normalize_utc_instant(ingested_raw, field_name="ingested_at") if ingested_raw is not None else None

    tier = record.get("confidence_tier")
    tier_norm = tier if tier in CONFIDENCE_TIERS else "unknown"
    verification_state = VERIFICATION_STATE_BY_TIER[tier_norm]

    return {
        "selection_key": record.get("selection_key"),
        "source_id": record.get("source_id"),
        "source_record_id": record.get("source_record_id"),
        "observed_at": observed_utc,
        "observed_time_status": "known" if observed_utc is not None else "unknown",
        "ingested_at": ingested_utc,
        "collector_version": record.get("collector_version"),
        "schema_version": record.get("schema_version"),
        "payload_sha256": record.get("payload_sha256"),
        "confidence_tier": tier_norm,
        "verification_state": verification_state,
        "unverified": verification_state != "verified",
        "catalog_id": record.get("catalog_id"),
        "match_confidence": record.get("match_confidence"),
    }


def _serialize_csv_bytes(fields: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(list(fields))
    for row in rows:
        cells = []
        for field_name in fields:
            val = row.get(field_name)
            if val is None:
                cells.append("")
            elif isinstance(val, bool):
                cells.append("true" if val else "false")
            else:
                cells.append(str(val))
        writer.writerow(cells)
    return buf.getvalue().encode("utf-8")


def _serialize_export_payload(
    *,
    export_format: str,
    selected_fields: tuple[str, ...],
    rows: list[dict[str, Any]],
) -> bytes:
    if export_format == "csv":
        return _serialize_csv_bytes(selected_fields, rows)
    return canonical_json_bytes({"fields": list(selected_fields), "rows": rows})


def _enforce_row_and_byte_bounds(
    *,
    export_format: str,
    selected_fields: tuple[str, ...],
    rows: list[dict[str, Any]],
    receipts: list[dict[str, Any]],
    max_rows: int,
    max_bytes: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bytes, dict[str, int], list[str]]:
    """Apply row cap and byte-size cap deterministically without exceeding either bound."""
    omissions: dict[str, int] = {}
    warnings: list[str] = []

    bounded_rows = list(rows)
    bounded_receipts = list(receipts)

    if len(bounded_rows) > max_rows:
        dropped = len(bounded_rows) - max_rows
        bounded_rows = bounded_rows[:max_rows]
        bounded_receipts = bounded_receipts[:max_rows]
        omissions["truncated_at_row_cap"] = dropped
        warnings.append("truncated_at_row_cap")

    payload_bytes = _serialize_export_payload(
        export_format=export_format,
        selected_fields=selected_fields,
        rows=bounded_rows,
    )
    if len(payload_bytes) > max_bytes:
        byte_dropped = 0
        while bounded_rows and len(payload_bytes) > max_bytes:
            bounded_rows.pop()
            bounded_receipts.pop()
            byte_dropped += 1
            payload_bytes = _serialize_export_payload(
                export_format=export_format,
                selected_fields=selected_fields,
                rows=bounded_rows,
            )
        if len(payload_bytes) > max_bytes:
            raise ExportValidationError(
                "export_bound_exceeded",
                "export header exceeds max_bytes size cap",
            )
        omissions["truncated_at_byte_cap"] = byte_dropped
        warnings.append("truncated_at_byte_cap")

    return bounded_rows, bounded_receipts, payload_bytes, omissions, warnings


def _warning_items(codes: Sequence[str]) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    for code in codes:
        if code in seen:
            continue
        seen.add(code)
        spec = WARNING_SPEC[code]
        items.append(
            {
                "code": code,
                "severity": spec["severity"],
                "label": spec["label"],
                "icon": spec["icon"],
                "description": spec["description"],
                "non_color_only": True,
            }
        )
    return items


def generate_bounded_export(
    *,
    actor: ActorScope,
    records: Sequence[Mapping[str, Any]],
    dataset: str = "devices",
    export_format: str = "csv",
    selected_fields: Sequence[str] | None = None,
    max_rows: int | None = None,
    max_bytes: int | None = None,
    export_id: str = "exp_synthetic_0001",
    requested_at: str = "2026-03-10T00:00:00Z",
    generated_at: str = "2026-03-10T00:00:05Z",
    expires_at: str = "2026-03-11T00:00:00Z",
    audit_correlation_id: str = "audit_export_synthetic_0001",
    client_tenant_id: str | None = None,
    strict_tenant_records: bool = True,
) -> dict[str, Any]:
    """Generate a tenant-scoped, bounded, sanitized export bundle with receipt provenance."""
    access = evaluate_actor_access(actor, client_tenant_id=client_tenant_id)
    if not access.allowed:
        raise ExportSecurityError(access.code or "access_denied", access.message, http_status=access.http_status)

    if export_format not in EXPORT_FORMATS:
        raise ExportValidationError("invalid_format", f"unsupported export format {export_format!r}")
    fields = validate_field_selection(dataset, selected_fields)
    resolved_max_rows, resolved_max_bytes = validate_export_bounds(max_rows=max_rows, max_bytes=max_bytes)

    req_utc = normalize_utc_instant(requested_at, field_name="requested_at")
    gen_utc = normalize_utc_instant(generated_at, field_name="generated_at")
    exp_utc = normalize_utc_instant(expires_at, field_name="expires_at")
    if exp_utc <= gen_utc:
        raise ExportSecurityError("export_expired", DENIAL_MESSAGES["export_expired"], http_status=403)

    omissions: dict[str, int] = {}
    warning_codes: list[str] = []
    withheld_fields_all: set[str] = set()
    masked_fields_all: set[str] = set()
    total_formula_neutralized = 0
    candidate_rows: list[dict[str, Any]] = []
    candidate_receipts: list[dict[str, Any]] = []
    saw_unverified = False

    def add_omission(reason: str, count: int = 1) -> None:
        if count > 0:
            omissions[reason] = omissions.get(reason, 0) + count

    sorted_records = sorted(
        records,
        key=lambda rec: (
            str(rec.get("selection_key") or ""),
            str(rec.get("observation_id") or ""),
            str(rec.get("source_record_id") or ""),
        ),
    )

    for raw_rec in sorted_records:
        rec_tenant = raw_rec.get("tenant_id")
        if rec_tenant != actor.tenant_id:
            if strict_tenant_records:
                raise ExportSecurityError(
                    "cross_tenant_record",
                    "cross-tenant record detected in export input",
                    http_status=403,
                )
            add_omission("cross_tenant_excluded")
            continue

        tombstone = raw_rec.get("retention_tombstone")
        if isinstance(tombstone, Mapping) and tombstone.get("accessible") is False:
            add_omission("retention_tombstoned")
            warning_codes.append("retention_tombstones_omitted")
            continue

        visible, omit_reason = _is_record_visible_to_actor(raw_rec, actor)
        if not visible:
            add_omission(omit_reason or "devices_not_visible_to_requester")
            warning_codes.append("other_principal_records_omitted")
            continue

        cleaned, stripped, saw_raw = _strip_forbidden_fields(raw_rec)
        if stripped:
            withheld_fields_all.update(stripped)
            add_omission("credential_fields_stripped", len(stripped))
            warning_codes.append("raw_and_credentials_stripped")
        if saw_raw:
            add_omission("raw_payload_digest_only")
            warning_codes.append("raw_and_credentials_stripped")

        projected_row, masked_fields, formula_hits = _project_and_mask_row(
            cleaned, fields
        )
        if masked_fields:
            masked_fields_all.update(masked_fields)
            warning_codes.append("restricted_fields_masked")
        if formula_hits:
            total_formula_neutralized += formula_hits
            warning_codes.append("formula_values_neutralized")

        receipt = _build_source_receipt(cleaned)
        if receipt["unverified"]:
            saw_unverified = True

        candidate_rows.append(projected_row)
        candidate_receipts.append(receipt)

    if saw_unverified:
        warning_codes.append("unverified_records_included")

    bounded_rows, bounded_receipts, payload_bytes, bound_omissions, bound_warnings = (
        _enforce_row_and_byte_bounds(
            export_format=export_format,
            selected_fields=fields,
            rows=candidate_rows,
            receipts=candidate_receipts,
            max_rows=resolved_max_rows,
            max_bytes=resolved_max_bytes,
        )
    )
    for k, v in bound_omissions.items():
        add_omission(k, v)
    warning_codes.extend(bound_warnings)

    truncated = bool(bound_omissions)
    warnings = _warning_items(warning_codes)
    body_obj = {
        "dataset": dataset,
        "format": export_format,
        "fields": list(fields),
        "rows": bounded_rows,
    }
    body_sha256 = sha256_prefixed(body_obj)
    payload_text = payload_bytes.decode("utf-8")
    payload_sha256 = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()

    receipt_id = f"rcpt_{export_id}"
    manifest_core = {
        "contract_version": CONTRACT_VERSION,
        "export_id": export_id,
        "receipt_id": receipt_id,
        "plane": PLANE.value,
        "collection": COLLECTION,
        "tenant_id": actor.tenant_id,
        "requested_by": actor.account_id,
        "actor_role": actor.role,
        "purpose": actor.purpose,
        "dataset": dataset,
        "format": export_format,
        "selected_fields": list(fields),
        "masked_fields": sorted(masked_fields_all),
        "withheld_fields": sorted(withheld_fields_all),
        "raw_returned": False,
        "formula_cells_neutralized": total_formula_neutralized,
        "requested_at": req_utc,
        "generated_at": gen_utc,
        "expires_at": exp_utc,
        "counts": {
            "candidate_rows": len(candidate_rows),
            "exported_rows": len(bounded_rows),
            "omitted_rows": sum(omissions.values()),
            "byte_size": len(payload_bytes),
            "max_rows": resolved_max_rows,
            "max_bytes": resolved_max_bytes,
            "truncated": truncated,
        },
        "omissions": dict(sorted(omissions.items())),
        "warnings": warnings,
        "source_receipts": bounded_receipts,
        "audit_correlation_id": audit_correlation_id,
        "body_sha256": body_sha256,
        "payload_sha256": payload_sha256,
    }
    manifest_sha256 = sha256_prefixed(manifest_core)
    receipt_provenance = dict(manifest_core)
    receipt_provenance["manifest_sha256"] = manifest_sha256

    return {
        "export_id": export_id,
        "state": "completed",
        "format": export_format,
        "dataset": dataset,
        "selected_fields": list(fields),
        "masked_fields": sorted(masked_fields_all),
        "withheld_fields": sorted(withheld_fields_all),
        "raw_returned": False,
        "rows": bounded_rows,
        "payload_text": payload_text,
        "byte_size": len(payload_bytes),
        "truncated": truncated,
        "warnings": warnings,
        "omissions": dict(sorted(omissions.items())),
        "receipt_provenance": receipt_provenance,
    }


def verify_export_receipt(bundle: Mapping[str, Any]) -> list[str]:
    """Verify export receipt provenance hashes, counts, and raw-redaction invariants."""
    errors: list[str] = []
    receipt = bundle.get("receipt_provenance")
    if not isinstance(receipt, Mapping):
        return ["missing_receipt_provenance"]

    if receipt.get("raw_returned") is not False:
        errors.append("raw_returned_must_be_false")

    body_obj = {
        "dataset": bundle.get("dataset"),
        "format": bundle.get("format"),
        "fields": list(bundle.get("selected_fields") or []),
        "rows": list(bundle.get("rows") or []),
    }
    expected_body_sha = sha256_prefixed(body_obj)
    if receipt.get("body_sha256") != expected_body_sha:
        errors.append("body_sha256_mismatch")

    payload_text = bundle.get("payload_text")
    if not isinstance(payload_text, str):
        errors.append("missing_payload_text")
    else:
        payload_bytes = payload_text.encode("utf-8")
        expected_payload_sha = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
        if receipt.get("payload_sha256") != expected_payload_sha:
            errors.append("payload_sha256_mismatch")
        counts = receipt.get("counts") or {}
        if counts.get("byte_size") != len(payload_bytes):
            errors.append("byte_size_mismatch")
        if counts.get("exported_rows") != len(bundle.get("rows") or []):
            errors.append("exported_rows_mismatch")
        max_rows = counts.get("max_rows", 0)
        max_bytes = counts.get("max_bytes", 0)
        if counts.get("exported_rows", 0) > max_rows:
            errors.append("row_cap_exceeded")
        if counts.get("byte_size", 0) > max_bytes:
            errors.append("byte_cap_exceeded")

    manifest_core = {k: v for k, v in receipt.items() if k != "manifest_sha256"}
    if receipt.get("manifest_sha256") != sha256_prefixed(manifest_core):
        errors.append("manifest_sha256_mismatch")

    return errors


class ExportDownloadController:
    """Session-bound, tenant-fenced dashboard export controller with revocation & boundaries."""

    def __init__(
        self,
        *,
        actor: ActorScope,
        records_by_tenant: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
        clock_now: str = "2026-03-10T00:00:05Z",
    ) -> None:
        self.actor = actor
        self.tenant_epoch = 1
        self.request_seq = 0
        self.clock_now = normalize_utc_instant(clock_now, field_name="clock_now")
        self._records_by_tenant: dict[str, list[dict[str, Any]]] = {
            tid: [copy.deepcopy(dict(r)) for r in recs]
            for tid, recs in (records_by_tenant or {}).items()
        }
        self._jobs: dict[str, ExportJob] = {}
        self._private_cache: dict[str, Any] = {}
        self._cursor: str | None = None
        self.discarded_stale_responses: list[str] = []

    def set_cursor(self, cursor: str | None) -> None:
        self._cursor = cursor

    @property
    def cursor(self) -> str | None:
        return self._cursor

    def swap_tenant(self, new_actor: ActorScope) -> None:
        """Switch active session tenant, purging all private caches and bumping epoch."""
        self.tenant_epoch += 1
        self.request_seq += 1
        self._private_cache.clear()
        self._cursor = None
        self.actor = new_actor

    def request_export(
        self,
        *,
        export_id: str,
        dataset: str = "devices",
        export_format: str = "csv",
        selected_fields: Sequence[str] | None = None,
        max_rows: int | None = None,
        max_bytes: int | None = None,
        expires_at: str = "2026-03-11T00:00:00Z",
        client_tenant_id: str | None = None,
    ) -> ExportJob:
        access = evaluate_actor_access(self.actor, client_tenant_id=client_tenant_id)
        if not access.allowed:
            raise ExportSecurityError(access.code or "access_denied", access.message, http_status=access.http_status)
        if export_format not in EXPORT_FORMATS:
            raise ExportValidationError("invalid_format", f"unsupported format {export_format!r}")
        fields = validate_field_selection(dataset, selected_fields)
        rows_cap, bytes_cap = validate_export_bounds(max_rows=max_rows, max_bytes=max_bytes)
        exp_utc = normalize_utc_instant(expires_at, field_name="expires_at")
        if exp_utc <= self.clock_now:
            raise ExportValidationError("invalid_expiry", "expires_at must be in the future")

        tenant_records = self._records_by_tenant.get(self.actor.tenant_id, [])
        record_ids = tuple(
            str(r.get("selection_key") or r.get("observation_id") or "")
            for r in tenant_records
            if r.get("tenant_id") == self.actor.tenant_id
        )
        job = ExportJob(
            export_id=export_id,
            tenant_id=self.actor.tenant_id,
            requested_by=self.actor.account_id,
            actor_role=self.actor.role,
            purpose=self.actor.purpose,
            dataset=dataset,
            export_format=export_format,
            selected_fields=fields,
            max_rows=rows_cap,
            max_bytes=bytes_cap,
            requested_at=self.clock_now,
            expires_at=exp_utc,
            state="ready",
            record_ids=record_ids,
        )
        self._jobs[export_id] = job
        return job

    def revoke_export(self, export_id: str, *, reason: str = "revoked_by_actor") -> ExportJob:
        job = self._jobs.get(export_id)
        if job is None or job.tenant_id != self.actor.tenant_id:
            raise ExportSecurityError("export_not_found", DENIAL_MESSAGES["export_not_found"], http_status=404)
        updated = replace(
            job,
            state="revoked",
            revoked_reason=reason,
            revoked_at=self.clock_now,
        )
        self._jobs[export_id] = updated
        self._private_cache.pop(export_id, None)
        return updated

    def invalidate_exports_for_record(self, record_id: str) -> list[str]:
        """Invalidate tenant exports containing a deleted record (E14-14 / deletion cascade)."""
        invalidated: list[str] = []
        for export_id, job in list(self._jobs.items()):
            if job.tenant_id == self.actor.tenant_id and record_id in job.record_ids and job.state in {"ready", "completed", "pending"}:
                self._jobs[export_id] = replace(
                    job,
                    state="invalidated",
                    revoked_reason="privacy_deletion_cascade",
                    revoked_at=self.clock_now,
                )
                self._private_cache.pop(export_id, None)
                invalidated.append(export_id)
        return sorted(invalidated)

    def download_export(self, export_id: str, *, now: str | None = None) -> dict[str, Any]:
        """Re-check actor scope, export revocation/expiry, and generate bounded output."""
        check_now = normalize_utc_instant(now or self.clock_now, field_name="now")
        job = self._jobs.get(export_id)
        if job is None or job.tenant_id != self.actor.tenant_id:
            raise ExportSecurityError("export_not_found", DENIAL_MESSAGES["export_not_found"], http_status=404)

        access = evaluate_actor_access(self.actor, purpose=job.purpose)
        if not access.allowed:
            self._jobs[export_id] = replace(job, state="failed_access_revoked")
            raise ExportSecurityError(
                "export_access_revoked",
                DENIAL_MESSAGES["export_access_revoked"],
                http_status=403,
            )

        if job.state == "revoked":
            raise ExportSecurityError("export_revoked", DENIAL_MESSAGES["export_revoked"], http_status=403)
        if job.state == "invalidated":
            raise ExportSecurityError("export_invalidated", DENIAL_MESSAGES["export_invalidated"], http_status=403)
        if job.state == "expired" or job.expires_at <= check_now:
            self._jobs[export_id] = replace(job, state="expired")
            raise ExportSecurityError("export_expired", DENIAL_MESSAGES["export_expired"], http_status=403)

        records = self._records_by_tenant.get(self.actor.tenant_id, [])
        bundle = generate_bounded_export(
            actor=self.actor,
            records=records,
            dataset=job.dataset,
            export_format=job.export_format,
            selected_fields=job.selected_fields,
            max_rows=job.max_rows,
            max_bytes=job.max_bytes,
            export_id=job.export_id,
            requested_at=job.requested_at,
            generated_at=check_now,
            expires_at=job.expires_at,
            strict_tenant_records=True,
        )
        self._jobs[export_id] = replace(job, state="completed")
        self._private_cache[export_id] = bundle
        return bundle

    def receive_async_export(
        self,
        *,
        tenant_epoch: int,
        request_tenant_id: str,
        payload: Mapping[str, Any],
    ) -> bool:
        """Fence delayed prior-tenant export responses so stale data never renders."""
        if tenant_epoch != self.tenant_epoch or request_tenant_id != self.actor.tenant_id:
            self.discarded_stale_responses.append(f"epoch:{tenant_epoch}")
            return False
        self._private_cache["latest_async"] = copy.deepcopy(dict(payload))
        return True


def _boundary_for_state(
    *,
    access: AccessDecision,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
    item_count: int = 0,
) -> dict[str, Any]:
    if not access.allowed:
        status = "denied"
        code = error_code or "UAD_AUTH_FORBIDDEN"
        spec = ERROR_CATALOG.get(code)
        msg = access.message
        ann = shell_a11y.announce("denied")
        return {
            "status": status,
            "http_status": access.http_status,
            "code": code,
            "retryable": spec.retryable if spec else False,
            "message": msg,
            "aria_busy": False,
            "announcement": {**ann, "message": msg},
            "focus": ann["focus"],
        }
    if loading:
        status = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        ann = shell_a11y.announce(status)
        return {
            "status": status,
            "http_status": None,
            "code": None,
            "retryable": False,
            "message": ann["message"],
            "aria_busy": True,
            "announcement": ann,
            "focus": ann["focus"],
        }
    if http_status >= 400 or error_code is not None:
        code = error_code or DEFAULT_STATUS_CODE.get(http_status, "UAD_INTERNAL")
        spec = ERROR_CATALOG.get(code)
        if spec is not None and http_status in (400, 401, 403, 404, 429, 500, 503) and spec.http_status != http_status:
            raise ExportSecurityError(
                "ambiguous_error_mapping",
                f"{code} requires {spec.http_status}, got {http_status}",
            )
        status = "denied" if http_status in DENIED_HTTP_STATUSES else "error"
        ann = shell_a11y.announce(status, code if spec else None)
        return {
            "status": status,
            "http_status": http_status,
            "code": code,
            "retryable": spec.retryable if spec else False,
            "message": ann["message"],
            "aria_busy": False,
            "announcement": ann,
            "focus": ann["focus"],
        }
    status = "ready" if item_count > 0 else "empty"
    ann = shell_a11y.announce(status)
    return {
        "status": status,
        "http_status": 200,
        "code": None,
        "retryable": False,
        "message": ann["message"],
        "aria_busy": False,
        "announcement": ann,
        "focus": ann["focus"],
    }


def build_export_view(
    *,
    actor: ActorScope,
    records: Sequence[Mapping[str, Any]] = (),
    url: str = ROUTE_PATH,
    selected_fields: Sequence[str] | None = None,
    max_rows: int | None = None,
    max_bytes: int | None = None,
    export_id: str = "exp_synthetic_0001",
    export_state: str = "ready",
    requested_at: str = "2026-03-10T00:00:00Z",
    generated_at: str = "2026-03-10T00:00:05Z",
    expires_at: str = "2026-03-11T00:00:00Z",
    client_tenant_id: str | None = None,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
) -> dict[str, Any]:
    """Build the full WCAG 2.2 AA export view model and fail-closed boundary state."""
    a11y = shell_a11y.a11y_contract()
    capabilities = {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "raw_export_allowed": False,
        "synchronous_collector_execution": False,
        "actions": [],
    }
    url_state = parse_export_url(url)
    access = evaluate_actor_access(actor, client_tenant_id=client_tenant_id)

    if not access.allowed:
        boundary = _boundary_for_state(access=access)
        return {
            "contract_version": CONTRACT_VERSION,
            "route": ROUTE_PATH,
            "plane": PLANE.value,
            "collection": COLLECTION,
            "heading": PAGE_TITLE,
            "heading_id": PAGE_HEADING_ID,
            "access": {
                "status": "denied",
                "code": access.code,
                "http_status": access.http_status,
                "message": access.message,
                "aria": access.aria,
            },
            "boundary": boundary,
            "url_state": url_state.to_url(),
            "export": None,
            "warnings": [],
            "receipt_provenance": None,
            "a11y": a11y,
            "capabilities": capabilities,
        }

    if export_state in {"revoked", "invalidated", "expired"}:
        denial_code = f"export_{export_state}"
        revoked_access = _denied_decision(denial_code, http_status=403)
        boundary = _boundary_for_state(access=revoked_access)
        return {
            "contract_version": CONTRACT_VERSION,
            "route": ROUTE_PATH,
            "plane": PLANE.value,
            "collection": COLLECTION,
            "heading": PAGE_TITLE,
            "heading_id": PAGE_HEADING_ID,
            "access": {
                "status": "denied",
                "code": denial_code,
                "http_status": 403,
                "message": revoked_access.message,
                "aria": revoked_access.aria,
            },
            "boundary": boundary,
            "url_state": url_state.to_url(),
            "export": None,
            "warnings": [],
            "receipt_provenance": None,
            "a11y": a11y,
            "capabilities": capabilities,
        }

    if loading or http_status >= 400 or error_code is not None:
        boundary = _boundary_for_state(
            access=access,
            loading=loading,
            elapsed_ms=elapsed_ms,
            http_status=http_status,
            error_code=error_code,
        )
        return {
            "contract_version": CONTRACT_VERSION,
            "route": ROUTE_PATH,
            "plane": PLANE.value,
            "collection": COLLECTION,
            "heading": PAGE_TITLE,
            "heading_id": PAGE_HEADING_ID,
            "access": {
                "status": "authorized",
                "code": None,
                "http_status": 200,
                "message": access.message,
                "aria": access.aria,
            },
            "boundary": boundary,
            "url_state": url_state.to_url(),
            "export": None,
            "warnings": [],
            "receipt_provenance": None,
            "a11y": a11y,
            "capabilities": capabilities,
        }

    effective_fields: Sequence[str] | None = (
        selected_fields
        if selected_fields is not None
        else (url_state.fields if url_state.fields else None)
    )
    effective_max_rows = max_rows if max_rows is not None else url_state.max_rows

    bundle = generate_bounded_export(
        actor=actor,
        records=records,
        dataset=url_state.dataset,
        export_format=url_state.export_format,
        selected_fields=effective_fields,
        max_rows=effective_max_rows,
        max_bytes=max_bytes,
        export_id=export_id,
        requested_at=requested_at,
        generated_at=generated_at,
        expires_at=expires_at,
        strict_tenant_records=True,
    )
    boundary = _boundary_for_state(access=access, item_count=len(bundle["rows"]))
    return {
        "contract_version": CONTRACT_VERSION,
        "route": ROUTE_PATH,
        "plane": PLANE.value,
        "collection": COLLECTION,
        "heading": PAGE_TITLE,
        "heading_id": PAGE_HEADING_ID,
        "access": {
            "status": "authorized",
            "code": None,
            "http_status": 200,
            "message": access.message,
            "aria": access.aria,
        },
        "boundary": boundary,
        "url_state": url_state.to_url(),
        "export": bundle,
        "warnings": bundle["warnings"],
        "receipt_provenance": bundle["receipt_provenance"],
        "a11y": a11y,
        "capabilities": capabilities,
    }


def render_field_table() -> str:
    """Render the export field selection & masking table as Markdown."""
    lines = ["| field | label | classification | restricted | datasets |", "|---|---|---|---|---|"]
    for spec in FIELD_CATALOG:
        datasets = ", ".join(sorted(spec.datasets))
        restricted = "masked (`[MASKED]`)" if spec.restricted else "no"
        lines.append(
            f"| `{spec.name}` | {spec.label} | `{spec.classification}` | {restricted} | {datasets} |"
        )
    return "\n".join(lines)


def render_warning_table() -> str:
    """Render the non-color-only export warning table as Markdown."""
    lines = ["| code | severity | label | icon |", "|---|---|---|---|"]
    for code, spec in WARNING_SPEC.items():
        lines.append(
            f"| `{code}` | `{spec['severity']}` | {spec['label']} | `{spec['icon']}` |"
        )
    return "\n".join(lines)


def render_boundary_table() -> str:
    """Render the WCAG 2.2 AA boundary table as Markdown."""
    rows = [
        ("loading", "loading=True, elapsed_ms=400", "loading", "polite", True),
        ("slow", "loading=True, elapsed_ms=1500", "slow", "polite", True),
        ("ready", "http_status=200, exported_rows=1", "ready", "polite", False),
        ("empty", "http_status=200, exported_rows=0", "empty", "polite", False),
        ("denied-403", "membership=revoked / missing scope / revoked export", "denied", "assertive", False),
        ("error-503", "http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE", "error", "assertive", False),
        ("error-400", "http_status=400, code=UAD_REQ_INVALID_FORMAT", "error", "assertive", False),
    ]
    lines = ["| state | input | boundary | politeness | aria_busy |", "|---|---|---|---|---|"]
    for state, inp, boundary, politeness, busy in rows:
        lines.append(f"| `{state}` | {inp} | {boundary} | {politeness} | {busy} |")
    return "\n".join(lines)


def load_fixture(path: Path) -> dict[str, Any]:
    """Load and validate that a JSON fixture is explicitly marked synthetic."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("synthetic") is not True:
        raise ExportValidationError("non_synthetic_fixture", "fixture must carry synthetic=true")
    return data
