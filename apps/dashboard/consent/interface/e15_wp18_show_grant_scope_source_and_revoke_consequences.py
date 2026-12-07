"""Consent interface view model and fail-closed state machine (E15-18, UAD-E15-WP18-T01, #1151).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/consent/interface/`` so full-repo pytest runs never collide.

Models the tenant-scoped consent interface at ``/privacy/consents`` on the
``private_user_device`` plane (``user_data`` collection):

- **Strict separation of passive discovery and BOINC/Folding@home compute
  opt-in**: ``passive_discovery`` (hardware/software inventory) never
  authorizes workload execution; ``compute_participation`` requires a separate,
  explicit affirmative opt-in; bundled grants fail closed.
- **Zero workload dispatch from the consent interface**: viewing, filtering,
  granting passive discovery, refusing/denying either purpose, revoking a
  grant, or encountering stale/expired consent never emits any BOINC,
  Folding@home, or compute workload dispatch request.
- **Plain-language scope, source, and revoke consequences**: every grant and
  action preview explains in plain language what scope is covered (tenant vs
  single opaque device), where the grant came from (source lineage with
  explicit verification/confidence state, never upgrading unverified claims),
  and what revoking it immediately stops and retains.
- **Fail-closed lifecycle & tenant isolation**: supports ``active``,
  ``denied``, ``revoked`` (boundary ``now >= withdrawn_at``), ``expired``, and
  ``stale`` (revised policy notice or not-yet-effective), rejects cross-tenant
  records, never places tenant/device/raw identifiers in URLs, and satisfies
  WCAG 2.2 AA landmark, live-region, keyboard, and non-color-only semantics.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode

ROOT = Path(__file__).resolve().parents[4]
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

CONTRACT_VERSION = "1.0.0"
ROUTE_PATH = "/privacy/consents"
PLANE = Plane.PRIVATE_USER_DEVICE
COLLECTION = "user_data"
REQUIRED_READ_SCOPE = "consent:read"
REQUIRED_WRITE_SCOPE = "consent:write"
SLOW_THRESHOLD_MS = 1500

PAGE_TITLE = "Consent and compute opt-in"
PAGE_HEADING_ID = "consent-interface-heading"
MAIN_LANDMARK = "main-content"

PURPOSE_PASSIVE_DISCOVERY = "passive_discovery"
PURPOSE_COMPUTE_PARTICIPATION = "compute_participation"
PURPOSES: tuple[str, ...] = (
    PURPOSE_PASSIVE_DISCOVERY,
    PURPOSE_COMPUTE_PARTICIPATION,
)

SCOPE_TYPES = frozenset({"tenant", "device"})
RECORDED_DECISIONS = frozenset({"granted", "denied"})
CONSENT_STATUSES: tuple[str, ...] = (
    "active",
    "denied",
    "revoked",
    "expired",
    "stale",
)
VERIFICATION_STATES = frozenset({"verified", "unverified", "unknown"})
CONFIDENCE_TIERS = frozenset({"verified", "evidence_backed", "public_spec", "unknown"})

SELECTION_KEY_RE = re.compile(r"^dev_[0-9a-f]{32}$")
_EXPLICIT_INSTANT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$"
)
_OPAQUE_PRIVATE_HANDLE_RE = re.compile(
    r"\b(?:dev|tnt|unit|usr|enr|inst|obs|gnt)_[0-9a-f]{8,}\b", re.IGNORECASE
)
_PRIVATE_VALUE_PREFIX_RE = re.compile(
    r"(?i)(?:serial|tenant|device|unit|udid|enrollment|email|token|secret|credential|mac|hostname|ip|raw_payload|raw_value|raw_excerpt|grant_id)\s*[:=]"
)

FORBIDDEN_PRIVATE_KEYS = shell_security.FORBIDDEN_PRIVATE_KEYS | frozenset(
    {
        "actorid",
        "accountid",
        "computecommand",
        "computedispatch",
        "cursor",
        "dispatchtoken",
        "grantid",
        "hostname",
        "ipaddr",
        "macaddr",
        "payloadbytes",
        "rawblob",
        "rawexcerpt",
        "unitserial",
        "username",
    }
)
RESTRICTED_SOURCE_KEYS = frozenset(
    {
        "raw_payload",
        "raw_value",
        "raw_excerpt",
        "raw_blob",
        "ciphertext",
        "payload_bytes",
        "serial_number",
        "unit_serial",
        "serial",
        "device_id",
        "tenant_id",
        "udid",
        "mac_addr",
        "mac_address",
        "ip_addr",
        "hostname",
        "username",
        "account_id",
        "email",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "password",
        "api_key",
    }
)

ALLOWED_QUERY_KEYS = frozenset({"purpose", "status", "scope_level", "sort", "order"})
QUERY_PURPOSE_VALUES = frozenset({"all", *PURPOSES})
QUERY_STATUS_VALUES = frozenset({"all", *CONSENT_STATUSES})
QUERY_SCOPE_LEVEL_VALUES = frozenset({"all", "tenant", "device"})
QUERY_SORT_VALUES = frozenset({"effective_at", "purpose", "status"})
QUERY_ORDER_VALUES = frozenset({"asc", "desc"})
MAX_QUERY_STRING_LENGTH = 512

MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})
DENIED_HTTP_STATUSES = frozenset({401, 402, 403})
DEFAULT_STATUS_CODE = {
    400: "UAD_REQ_INVALID_FORMAT",
    401: "UAD_AUTH_UNAUTHENTICATED",
    403: "UAD_AUTH_FORBIDDEN",
    404: "UAD_RESOURCE_NOT_FOUND",
    429: "UAD_RATE_LIMITED",
    500: "UAD_INTERNAL",
    503: "UAD_DEPENDENCY_UNAVAILABLE",
}
STATUS_FALLBACK_MESSAGE = {
    402: "This feature is not available for this edition.",
    422: "The request could not be processed.",
}
GENERIC_MESSAGE = "The request could not be completed."

DENIAL_MESSAGES = {
    "membership_revoked": "Access to consent controls was revoked for this organization.",
    "membership_expired": "Access to consent controls has expired for this organization.",
    "membership_missing": "Consent controls are unavailable for this session.",
    "tenant_mismatch": "Consent controls are unavailable for this session.",
    "missing_scope": "You do not have permission to view consent records.",
    "missing_write_scope": "You do not have permission to change consent decisions.",
}

STATUS_BADGES: dict[str, dict[str, str]] = {
    "active": {"label": "Active", "symbol": "[+]", "tone": "positive"},
    "denied": {"label": "Refused / Denied", "symbol": "[x]", "tone": "neutral"},
    "revoked": {"label": "Revoked", "symbol": "[-]", "tone": "warning"},
    "expired": {"label": "Expired", "symbol": "[!]", "tone": "warning"},
    "stale": {"label": "Stale - Re-consent required", "symbol": "[~]", "tone": "warning"},
}

PURPOSE_SPECS: dict[str, dict[str, Any]] = {
    PURPOSE_PASSIVE_DISCOVERY: {
        "purpose": PURPOSE_PASSIVE_DISCOVERY,
        "title": "Passive inventory discovery",
        "section_id": "passive-discovery-section",
        "categories": ("hardware", "software"),
        "authorizes_work_execution": False,
        "requires_explicit_opt_in": False,
        "separate_workload_opt_in_required": True,
        "scope_plain_description": (
            "Read-only hardware and software inventory metadata inside your "
            "organization's private user_data collection."
        ),
        "excluded_description": (
            "Does not authorize BOINC, Folding@home, or any compute workload execution, "
            "and never shares device-specific records with public catalogs."
        ),
        "revoke_short_summary": (
            "Stops new passive inventory collection immediately and starts "
            "consent-revocation expiry after tenant grace while keeping audit history."
        ),
        "revoke_effects": (
            "Stops new hardware and software inventory observations for this scope immediately.",
            "Marks existing raw observations and projected history in this scope for consent-revocation expiry after your tenant grace period, unless protected by an active legal hold.",
            "Retains the historical grant and revocation record plus non-payload lineage tombstones for auditability.",
            "Does not emit or alter BOINC or Folding@home workload dispatch requests.",
        ),
    },
    PURPOSE_COMPUTE_PARTICIPATION: {
        "purpose": PURPOSE_COMPUTE_PARTICIPATION,
        "title": "BOINC and Folding@home workload opt-in",
        "section_id": "compute-workload-section",
        "categories": ("compute",),
        "authorizes_work_execution": True,
        "requires_explicit_opt_in": True,
        "separate_workload_opt_in_required": True,
        "scope_plain_description": (
            "Separate explicit opt-in allowing authorized volunteer compute "
            "workloads (BOINC and Folding@home) within configured resource ceilings."
        ),
        "excluded_description": (
            "Independent of passive inventory discovery; granting or viewing this "
            "consent screen never starts a workload automatically."
        ),
        "revoke_short_summary": (
            "Ends BOINC and Folding@home compute workload authorization immediately at the "
            "revocation instant without altering passive discovery grants."
        ),
        "revoke_effects": (
            "Ends BOINC and Folding@home compute workload authorization immediately at the exact revocation timestamp.",
            "Prevents new volunteer compute scheduling or dispatch for this scope.",
            "Leaves separate passive discovery grants unchanged unless you revoke them separately.",
            "Retains the historical opt-in and revocation record for audit history.",
        ),
    },
}

BOUNDARY_TABLE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "state": "loading",
        "input": "loading=True, elapsed_ms=400",
        "boundary": "loading",
        "politeness": "polite",
        "aria_busy": True,
    },
    {
        "state": "slow",
        "input": "loading=True, elapsed_ms=1500",
        "boundary": "slow",
        "politeness": "polite",
        "aria_busy": True,
    },
    {
        "state": "ready",
        "input": "http_status=200, grant_count=2",
        "boundary": "ready",
        "politeness": "polite",
        "aria_busy": False,
    },
    {
        "state": "empty",
        "input": "http_status=200, grant_count=0",
        "boundary": "empty",
        "politeness": "polite",
        "aria_busy": False,
    },
    {
        "state": "denied-403",
        "input": "membership=revoked / missing consent:read",
        "boundary": "denied",
        "politeness": "assertive",
        "aria_busy": False,
    },
    {
        "state": "error-503",
        "input": "http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE",
        "boundary": "error",
        "politeness": "assertive",
        "aria_busy": False,
    },
    {
        "state": "error-400",
        "input": "http_status=400, code=UAD_REQ_INVALID_FORMAT",
        "boundary": "error",
        "politeness": "assertive",
        "aria_busy": False,
    },
)

SECTION_HEADINGS: tuple[dict[str, str], ...] = (
    {"level": "h1", "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
    {"level": "h2", "id": "passive-discovery-section", "text": "Passive inventory discovery"},
    {
        "level": "h2",
        "id": "compute-workload-section",
        "text": "BOINC and Folding@home workload opt-in",
    },
    {"level": "h2", "id": "grant-scope-source-section", "text": "Grant scope and source details"},
    {"level": "h2", "id": "revoke-consequences-section", "text": "Revocation consequences"},
    {"level": "h2", "id": "consent-history-section", "text": "Consent history"},
)


class ConsentInterfaceError(ValueError):
    """Base error for E15-18 consent interface contract violations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class ConsentInterfaceValidationError(ConsentInterfaceError):
    """Raised when URL query parameters, inputs, or consent payloads fail validation."""


class ConsentInterfaceSecurityError(ConsentInterfaceError):
    """Raised when a URL, record, or action crosses a tenant, privacy, or separation fence."""


def _parse_utc(value: str, field: str = "timestamp") -> datetime:
    if not isinstance(value, str) or not _EXPLICIT_INSTANT_RE.fullmatch(value.strip()):
        raise ConsentInterfaceValidationError(
            "invalid_timestamp",
            f"{field} must be an explicit-offset ISO-8601 UTC timestamp",
        )
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ConsentInterfaceValidationError(
            "invalid_timestamp", f"{field} is not a valid ISO-8601 instant"
        ) from exc
    return parsed.astimezone(timezone.utc)


def _format_utc(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _assert_nonprivate_text(value: str, where: str) -> str:
    if not isinstance(value, str):
        raise ConsentInterfaceValidationError("invalid_text", f"{where} must be a string")
    if shell_security.private_value_kind(value) is not None:
        raise ConsentInterfaceSecurityError(
            "private_value_forbidden",
            f"{where} contains a forbidden private identifier pattern",
        )
    if _OPAQUE_PRIVATE_HANDLE_RE.search(value) or _PRIVATE_VALUE_PREFIX_RE.search(value):
        raise ConsentInterfaceSecurityError(
            "private_value_forbidden",
            f"{where} contains a restricted opaque handle or private key prefix",
        )
    return value


def _validate_tenant(value: str | None) -> str:
    try:
        return validate_tenant_id(value)
    except ContractValidationError as exc:
        raise ConsentInterfaceSecurityError("tenant_context_invalid", exc.message) from exc


def _validate_selection_key(selection_key: str | None, scope_type: str) -> str | None:
    if scope_type == "tenant":
        if selection_key is not None:
            raise ConsentInterfaceValidationError(
                "unexpected_selection_key",
                "tenant-wide grants must not set a device selection_key",
            )
        return None
    if not isinstance(selection_key, str) or not SELECTION_KEY_RE.fullmatch(selection_key):
        raise ConsentInterfaceSecurityError(
            "invalid_selection_key",
            "device-scoped grants require an opaque dev_<32hex> selection_key",
        )
    return selection_key


@dataclass(frozen=True)
class ConsentQueryState:
    """URL-safe, non-private view filters for ``/privacy/consents``."""

    purpose: str = "all"
    status: str = "all"
    scope_level: str = "all"
    sort: str = "effective_at"
    order: str = "desc"

    def to_query(self) -> str:
        pairs: list[tuple[str, str]] = []
        defaults = {
            "purpose": "all",
            "status": "all",
            "scope_level": "all",
            "sort": "effective_at",
            "order": "desc",
        }
        for key in sorted(ALLOWED_QUERY_KEYS):
            val = getattr(self, key)
            if val != defaults[key]:
                pairs.append((key, val))
        return urlencode(pairs, quote_via=quote)

    def to_url(self) -> str:
        query = self.to_query()
        return f"{ROUTE_PATH}?{query}" if query else ROUTE_PATH


def parse_consent_query(query: str | Mapping[str, str] | None) -> ConsentQueryState:
    """Parse and validate URL query filters fail-closed (never private keys/values)."""
    if query is None or query == "" or query == "?" or query == {}:
        return ConsentQueryState()

    if isinstance(query, Mapping):
        items = [(str(k), str(v)) for k, v in query.items()]
    elif isinstance(query, str):
        if len(query) > MAX_QUERY_STRING_LENGTH:
            raise ConsentInterfaceValidationError(
                "query_too_long", "query string exceeds maximum allowed length"
            )
        text = query[1:] if query.startswith("?") else query
        items = parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    else:
        raise ConsentInterfaceValidationError("invalid_query", "query must be string or mapping")

    values: dict[str, str] = {}
    for raw_key, raw_val in items:
        norm_key = shell_security.normalize_key(raw_key)
        if norm_key in FORBIDDEN_PRIVATE_KEYS:
            raise ConsentInterfaceSecurityError(
                "private_key_forbidden",
                "tenant, device, grant, and credential keys are forbidden in URLs",
            )
        if raw_key in values:
            raise ConsentInterfaceValidationError(
                "duplicate_query_key", f"duplicate query parameter {raw_key!r}"
            )
        if raw_key not in ALLOWED_QUERY_KEYS:
            raise ConsentInterfaceValidationError(
                "unknown_query_key", f"unsupported query parameter {raw_key!r}"
            )
        if not raw_val.strip():
            raise ConsentInterfaceValidationError(
                "empty_query_value", f"query parameter {raw_key!r} must not be empty"
            )
        _assert_nonprivate_text(raw_val, f"query.{raw_key}")
        values[raw_key] = raw_val

    purpose = values.get("purpose", "all")
    if purpose not in QUERY_PURPOSE_VALUES:
        raise ConsentInterfaceValidationError("invalid_purpose_filter", "unsupported purpose filter")
    status = values.get("status", "all")
    if status not in QUERY_STATUS_VALUES:
        raise ConsentInterfaceValidationError("invalid_status_filter", "unsupported status filter")
    scope_level = values.get("scope_level", "all")
    if scope_level not in QUERY_SCOPE_LEVEL_VALUES:
        raise ConsentInterfaceValidationError(
            "invalid_scope_filter", "unsupported scope_level filter"
        )
    sort = values.get("sort", "effective_at")
    if sort not in QUERY_SORT_VALUES:
        raise ConsentInterfaceValidationError("invalid_sort", "unsupported sort key")
    order = values.get("order", "desc")
    if order not in QUERY_ORDER_VALUES:
        raise ConsentInterfaceValidationError("invalid_order", "order must be asc or desc")

    return ConsentQueryState(
        purpose=purpose,
        status=status,
        scope_level=scope_level,
        sort=sort,
        order=order,
    )


def parse_consent_url(url_or_path: str) -> ConsentQueryState:
    """Validate ``/privacy/consents`` path and query state fail-closed."""
    if (
        not isinstance(url_or_path, str)
        or not url_or_path.startswith("/")
        or "://" in url_or_path
        or "#" in url_or_path
        or any(ch.isspace() for ch in url_or_path)
    ):
        raise ConsentInterfaceSecurityError(
            "invalid_path", "route must be an absolute relative path without fragments"
        )
    base, _, query = url_or_path.partition("?")
    if any(seg in {".", ".."} for seg in base.split("/")):
        raise ConsentInterfaceSecurityError("invalid_path", "path traversal is forbidden")
    normalized_base = base.rstrip("/") or "/"
    if normalized_base != ROUTE_PATH:
        raise ConsentInterfaceSecurityError(
            "unknown_route", f"route must be {ROUTE_PATH!r}"
        )
    return parse_consent_query(query)


@dataclass(frozen=True)
class ConsentRecord:
    """Versioned, tenant-scoped consent record owned by ``user_data``."""

    grant_id: str
    tenant_id: str
    purpose: str
    categories: tuple[str, ...]
    scope_type: str
    policy_version: str
    recorded_decision: str
    effective_at: str
    source: Mapping[str, Any]
    selection_key: str | None = None
    device_label: str | None = None
    expires_at: str | None = None
    withdrawn_at: str | None = None
    legal_hold_active: bool = False
    grace_period_hours: int | None = None

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ConsentRecord":
        if not isinstance(raw, Mapping):
            raise ConsentInterfaceValidationError("invalid_record", "consent record must be an object")
        purpose = str(raw.get("purpose", ""))
        if purpose not in PURPOSE_SPECS:
            raise ConsentInterfaceValidationError("unknown_purpose", f"unsupported purpose {purpose!r}")
        expected_categories = PURPOSE_SPECS[purpose]["categories"]
        categories = tuple(raw.get("categories") or expected_categories)
        if set(categories) - set(expected_categories) or not categories:
            raise ConsentInterfaceSecurityError(
                "category_not_authorized_for_purpose",
                f"categories {categories!r} are not authorized for purpose {purpose!r}",
            )
        scope_type = str(raw.get("scope_type", ""))
        if scope_type not in SCOPE_TYPES:
            raise ConsentInterfaceValidationError("invalid_scope_type", f"invalid scope_type {scope_type!r}")
        tenant_id = _validate_tenant(raw.get("tenant_id"))
        selection_key = _validate_selection_key(raw.get("selection_key"), scope_type)
        recorded_decision = str(raw.get("recorded_decision", "granted"))
        if recorded_decision not in RECORDED_DECISIONS:
            raise ConsentInterfaceValidationError(
                "invalid_decision", f"invalid recorded_decision {recorded_decision!r}"
            )
        effective_at = _format_utc(_parse_utc(str(raw.get("effective_at", "")), "effective_at"))
        expires_raw = raw.get("expires_at")
        expires_at = _format_utc(_parse_utc(str(expires_raw), "expires_at")) if expires_raw else None
        withdrawn_raw = raw.get("withdrawn_at")
        withdrawn_at = _format_utc(_parse_utc(str(withdrawn_raw), "withdrawn_at")) if withdrawn_raw else None

        device_label_raw = raw.get("device_label")
        device_label = None
        if device_label_raw is not None:
            device_label = _assert_nonprivate_text(str(device_label_raw), "device_label")

        source = raw.get("source")
        if not isinstance(source, Mapping):
            raise ConsentInterfaceValidationError("missing_source", "consent record requires source metadata")

        grace_raw = raw.get("grace_period_hours")
        if grace_raw is not None and (
            isinstance(grace_raw, bool) or not isinstance(grace_raw, int) or grace_raw < 0
        ):
            raise ConsentInterfaceValidationError(
                "invalid_grace_period", "grace_period_hours must be a non-negative integer"
            )

        return cls(
            grant_id=str(raw["grant_id"]),
            tenant_id=tenant_id,
            purpose=purpose,
            categories=categories,
            scope_type=scope_type,
            policy_version=str(raw["policy_version"]),
            recorded_decision=recorded_decision,
            effective_at=effective_at,
            source=dict(source),
            selection_key=selection_key,
            device_label=device_label,
            expires_at=expires_at,
            withdrawn_at=withdrawn_at,
            legal_hold_active=bool(raw.get("legal_hold_active", False)),
            grace_period_hours=grace_raw,
        )


def classify_consent_state(
    record: ConsentRecord,
    *,
    current_policy_version: str,
    now: datetime,
) -> dict[str, Any]:
    """Evaluate a consent record fail-closed against ``current_policy_version`` and ``now``."""
    effective_dt = _parse_utc(record.effective_at, "effective_at")
    withdrawn_dt = _parse_utc(record.withdrawn_at, "withdrawn_at") if record.withdrawn_at else None
    expires_dt = _parse_utc(record.expires_at, "expires_at") if record.expires_at else None

    # Refusal and withdrawal win over stale/expired states (boundary: now >= withdrawn_at).
    if record.recorded_decision == "denied":
        status = "denied"
        authorized = False
        reason = "explicitly_refused"
        plain_status = "Refused by user/administrator; nothing is authorized or dispatched."
    elif withdrawn_dt is not None and now >= withdrawn_dt:
        status = "revoked"
        authorized = False
        reason = "withdrawn_consent"
        plain_status = (
            f"Revoked at {_format_utc(withdrawn_dt)}; authorization ended immediately and "
            "the historical record is retained."
        )
    elif record.policy_version != current_policy_version:
        status = "stale"
        authorized = False
        reason = "revised_notice_requires_reconsent"
        plain_status = (
            f"Stale consent: recorded under policy {record.policy_version}, but current "
            f"policy is {current_policy_version}. Re-consent is required before use."
        )
    elif now < effective_dt:
        status = "stale"
        authorized = False
        reason = "consent_not_yet_effective"
        plain_status = (
            f"Not yet active: becomes effective at {_format_utc(effective_dt)}."
        )
    elif expires_dt is not None and now >= expires_dt:
        status = "expired"
        authorized = False
        reason = "expired_consent"
        plain_status = (
            f"Expired at {_format_utc(expires_dt)}; authorization ended automatically."
        )
    else:
        status = "active"
        authorized = True
        reason = (
            "explicit_opt_in_active"
            if record.purpose == PURPOSE_COMPUTE_PARTICIPATION
            else "consent_active"
        )
        plain_status = (
            "Active explicit BOINC/Folding@home workload opt-in."
            if record.purpose == PURPOSE_COMPUTE_PARTICIPATION
            else "Active read-only passive discovery consent (never authorizes compute workloads)."
        )

    return {
        "status": status,
        "authorized": authorized,
        "authorizes_work_execution": bool(
            authorized and PURPOSE_SPECS[record.purpose]["authorizes_work_execution"]
        ),
        "reason": reason,
        "reconsent_required": status in {"stale", "expired"},
        "plain_status": plain_status,
        "badge": dict(STATUS_BADGES[status]),
    }


def build_plain_language_scope(record: ConsentRecord) -> dict[str, Any]:
    """Build plain-language scope explanation for a consent record."""
    spec = PURPOSE_SPECS[record.purpose]
    if record.scope_type == "tenant":
        target_summary = "All enrolled devices in your organization (tenant-wide scope)"
        target_label = "Organization-wide"
    else:
        device_desc = record.device_label or "Single enrolled device"
        target_summary = f"Only device {device_desc} ({record.selection_key})"
        target_label = f"Device: {device_desc}"

    expiry_text = (
        f"Expires at {record.expires_at}" if record.expires_at else "No fixed expiration date"
    )
    categories_text = ", ".join(record.categories)
    summary = (
        f"{spec['title']} ({target_label}): covers {categories_text} in user_data "
        f"under policy {record.policy_version} starting {record.effective_at} ({expiry_text}). "
        f"{spec['excluded_description']}"
    )
    return {
        "scope_type": record.scope_type,
        "target_label": target_label,
        "target_summary": target_summary,
        "selection_key": record.selection_key,
        "categories": list(record.categories),
        "collection": COLLECTION,
        "authorizes_work_execution": spec["authorizes_work_execution"],
        "policy_version": record.policy_version,
        "effective_at": record.effective_at,
        "expires_at": record.expires_at,
        "plain_language": summary,
        "excluded": spec["excluded_description"],
    }


def build_plain_language_source(record: ConsentRecord) -> dict[str, Any]:
    """Sanitize and explain grant source provenance in plain language without leaking raw secrets."""
    raw_source = dict(record.source)
    withheld_fields: list[str] = []
    for key in sorted(raw_source):
        if key in RESTRICTED_SOURCE_KEYS or shell_security.normalize_key(key) in FORBIDDEN_PRIVATE_KEYS:
            withheld_fields.append(key)

    origin_channel = _assert_nonprivate_text(
        str(raw_source.get("origin_channel", "unknown")), "source.origin_channel"
    )
    actor_role = _assert_nonprivate_text(
        str(raw_source.get("actor_role", "unknown")), "source.actor_role"
    )
    actor_label = _assert_nonprivate_text(
        str(raw_source.get("actor_label", "Unverified actor")), "source.actor_label"
    )
    source_id = _assert_nonprivate_text(
        str(raw_source.get("source_id", "unknown")), "source.source_id"
    )
    source_record_id = _assert_nonprivate_text(
        str(raw_source.get("source_record_id", "unknown")), "source.source_record_id"
    )
    collector_version = _assert_nonprivate_text(
        str(raw_source.get("collector_version", "unknown")), "source.collector_version"
    )
    schema_version = _assert_nonprivate_text(
        str(raw_source.get("schema_version", "unknown")), "source.schema_version"
    )

    verification_state = str(raw_source.get("verification_state", "unknown"))
    if verification_state not in VERIFICATION_STATES:
        verification_state = "unknown"
    confidence_tier = str(raw_source.get("confidence_tier", "unknown"))
    if confidence_tier not in CONFIDENCE_TIERS:
        confidence_tier = "unknown"

    uncertainty_labels: list[str] = []
    if verification_state != "verified":
        uncertainty_labels.append("unverified_source_lineage")
    if confidence_tier == "unknown":
        uncertainty_labels.append("unknown_confidence")
    if withheld_fields:
        uncertainty_labels.append("restricted_source_fields_withheld")

    channel_labels = {
        "dashboard_ui": "Dashboard consent interface",
        "enrollment_flow": "Device enrollment flow",
        "policy_migration": "Policy migration import",
        "tenant_admin_console": "Tenant administration console",
    }
    channel_text = channel_labels.get(origin_channel, f"Source channel ({origin_channel})")
    verification_text = (
        "verified source lineage"
        if verification_state == "verified"
        else f"{verification_state} source lineage (explicitly unverified)"
    )
    verb = "Refused" if record.recorded_decision == "denied" else "Recorded"
    plain_language = (
        f"{verb} via {channel_text} by {actor_label} ({actor_role}) from "
        f"{source_id}/{source_record_id} under policy {record.policy_version}; "
        f"{verification_text}."
    )

    return {
        "origin_channel": origin_channel,
        "actor_role": actor_role,
        "actor_label": actor_label,
        "source_id": source_id,
        "source_record_id": source_record_id,
        "collector_version": collector_version,
        "schema_version": schema_version,
        "verification_state": verification_state,
        "confidence_tier": confidence_tier,
        "uncertainty_labels": uncertainty_labels,
        "withheld_fields": withheld_fields,
        "raw_returned": False,
        "plain_language": plain_language,
    }


def build_plain_language_revoke_consequences(
    record: ConsentRecord,
    *,
    status: str,
) -> dict[str, Any]:
    """Explain exact, plain-language consequences of revoking this grant."""
    spec = PURPOSE_SPECS[record.purpose]
    effects = list(spec["revoke_effects"])
    if record.grace_period_hours is not None and record.purpose == PURPOSE_PASSIVE_DISCOVERY:
        effects.append(
            f"Configured tenant consent-revocation grace period before expiry: {record.grace_period_hours} hour(s)."
        )
    if record.legal_hold_active:
        effects.append(
            "An active legal hold currently preserves existing stored records from deletion even after revocation, while new collection or compute authorization still stops immediately."
        )

    can_revoke = status in {"active", "stale"} and record.recorded_decision == "granted"
    if status == "revoked":
        headline = f"Already revoked at {record.withdrawn_at}; historical record remains retained."
    elif status == "denied":
        headline = "Never granted (explicitly refused); nothing is active to revoke."
    else:
        headline = spec["revoke_short_summary"]

    return {
        "can_revoke": can_revoke,
        "effective_immediately": True,
        "history_retained": True,
        "auditable": True,
        "triggers_workload_dispatch": False,
        "legal_hold_active": record.legal_hold_active,
        "grace_period_hours": record.grace_period_hours,
        "headline": headline,
        "effects": effects,
        "confirmation_prompt": (
            f"Confirm revocation of {spec['title']} ({record.scope_type} scope). "
            + spec["revoke_short_summary"]
        ),
    }


class WorkloadDispatchSink:
    """Offline spy/sink verifying the consent interface emits zero workload requests."""

    def __init__(self) -> None:
        self._requests: list[dict[str, Any]] = []

    def emit(self, *, workload_type: str, tenant_id: str, selection_key: str | None) -> None:
        self._requests.append(
            {
                "workload_type": workload_type,
                "tenant_id": tenant_id,
                "selection_key": selection_key,
            }
        )

    @property
    def requests(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._requests)

    @property
    def count(self) -> int:
        return len(self._requests)

    def assert_no_dispatch(self) -> None:
        if self._requests:
            raise ConsentInterfaceSecurityError(
                "unexpected_workload_dispatch",
                f"consent interface unexpectedly emitted {len(self._requests)} workload request(s)",
            )


def evaluate_workload_dispatch_gate(
    records: Sequence[ConsentRecord],
    *,
    tenant_id: str,
    selection_key: str | None,
    current_policy_version: str,
    now: datetime,
) -> dict[str, Any]:
    """Fail-closed gate checking whether an explicit compute opt-in permits a workload.

    Passive discovery grants never satisfy this gate. Denied, revoked, expired,
    and stale grants fail closed.
    """
    verified_tenant = _validate_tenant(tenant_id)
    tenant_records = [r for r in records if r.tenant_id == verified_tenant]
    matching_scope = [
        r for r in tenant_records if r.scope_type == "tenant" or r.selection_key == selection_key
    ]
    compute_candidates = [
        r for r in matching_scope if r.purpose == PURPOSE_COMPUTE_PARTICIPATION
    ]

    for rec in compute_candidates:
        state = classify_consent_state(
            rec, current_policy_version=current_policy_version, now=now
        )
        if state["authorizes_work_execution"]:
            return {
                "allowed": True,
                "reason": state["reason"],
                "grant_id": rec.grant_id,
            }

    if compute_candidates:
        latest_state = classify_consent_state(
            compute_candidates[-1], current_policy_version=current_policy_version, now=now
        )
        return {
            "allowed": False,
            "reason": latest_state["reason"],
            "grant_id": None,
        }

    has_passive = any(
        r.purpose == PURPOSE_PASSIVE_DISCOVERY
        and classify_consent_state(
            r, current_policy_version=current_policy_version, now=now
        )["authorized"]
        for r in matching_scope
    )
    if has_passive:
        return {
            "allowed": False,
            "reason": "no_inventory_grant_authorizes_work_execution",
            "grant_id": None,
        }
    return {
        "allowed": False,
        "reason": "missing_compute_opt_in",
        "grant_id": None,
    }


def evaluate_consent_access(
    *,
    current_tenant_id: str | None,
    membership: Mapping[str, Any] | None,
    scopes: Sequence[str] | set[str] | frozenset[str],
    require_write: bool = False,
) -> dict[str, Any]:
    """Fail-closed private-plane authorization check for ``/privacy/consents``."""
    try:
        session_tenant = _validate_tenant(current_tenant_id)
    except ConsentInterfaceSecurityError:
        return {
            "allowed": False,
            "code": "tenant_mismatch",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "message": DENIAL_MESSAGES["tenant_mismatch"],
        }

    if not isinstance(membership, Mapping):
        return {
            "allowed": False,
            "code": "membership_missing",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "message": DENIAL_MESSAGES["membership_missing"],
        }

    status = str(membership.get("status", "missing"))
    if status not in MEMBERSHIP_STATUSES:
        status = "missing"
    if status == "revoked":
        return {
            "allowed": False,
            "code": "membership_revoked",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "message": DENIAL_MESSAGES["membership_revoked"],
        }
    if status == "expired":
        return {
            "allowed": False,
            "code": "membership_expired",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "message": DENIAL_MESSAGES["membership_expired"],
        }
    if status != "active":
        return {
            "allowed": False,
            "code": "membership_missing",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "message": DENIAL_MESSAGES["membership_missing"],
        }

    if membership.get("tenant_id") != session_tenant:
        return {
            "allowed": False,
            "code": "tenant_mismatch",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "message": DENIAL_MESSAGES["tenant_mismatch"],
        }

    scope_set = frozenset(scopes)
    if REQUIRED_READ_SCOPE not in scope_set:
        return {
            "allowed": False,
            "code": "missing_scope",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "message": DENIAL_MESSAGES["missing_scope"],
        }
    if require_write and REQUIRED_WRITE_SCOPE not in scope_set:
        return {
            "allowed": False,
            "code": "missing_write_scope",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "message": DENIAL_MESSAGES["missing_write_scope"],
        }

    return {
        "allowed": True,
        "code": None,
        "http_status": 200,
        "error_code": None,
        "message": "Authorized.",
        "can_write": REQUIRED_WRITE_SCOPE in scope_set,
    }


def resolve_boundary_state(
    *,
    access: Mapping[str, Any],
    item_count: int,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
) -> dict[str, Any]:
    """Deterministic shell boundary state with WCAG 2.2 AA politeness & focus target."""
    if loading:
        status = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        announcement = shell_a11y.announce(status)
        return {
            "status": status,
            "http_status": None,
            "error_code": None,
            "retryable": False,
            "aria_busy": True,
            "announcement": announcement,
            "focus": announcement["focus"],
        }

    if not access["allowed"] or http_status in DENIED_HTTP_STATUSES:
        resolved_status = http_status if http_status in DENIED_HTTP_STATUSES else access["http_status"]
        resolved_code = error_code or access["error_code"] or DEFAULT_STATUS_CODE.get(resolved_status)
        if resolved_code is not None and resolved_code in ERROR_CATALOG:
            spec = ERROR_CATALOG[resolved_code]
            if resolved_status is not None and spec.http_status != resolved_status:
                raise ConsentInterfaceSecurityError(
                    "ambiguous_error_mapping",
                    f"{resolved_code} requires {spec.http_status}, got {resolved_status}",
                )
        announcement = shell_a11y.announce("denied", resolved_code if resolved_code in ERROR_CATALOG else None)
        return {
            "status": "denied",
            "http_status": resolved_status,
            "error_code": resolved_code,
            "retryable": False,
            "aria_busy": False,
            "announcement": announcement,
            "focus": announcement["focus"],
        }

    if http_status >= 400:
        resolved_code = error_code or DEFAULT_STATUS_CODE.get(http_status)
        retryable = False
        if resolved_code is not None:
            if resolved_code not in ERROR_CATALOG:
                raise ConsentInterfaceSecurityError(
                    "unknown_error_code", f"{resolved_code!r} is not canonical"
                )
            spec = ERROR_CATALOG[resolved_code]
            if spec.http_status != http_status:
                raise ConsentInterfaceSecurityError(
                    "ambiguous_error_mapping",
                    f"{resolved_code} requires {spec.http_status}, got {http_status}",
                )
            retryable = spec.retryable
        announcement = shell_a11y.announce("error", resolved_code)
        return {
            "status": "error",
            "http_status": http_status,
            "error_code": resolved_code,
            "retryable": retryable,
            "aria_busy": False,
            "announcement": announcement,
            "focus": announcement["focus"],
        }

    status = "ready" if item_count > 0 else "empty"
    announcement = shell_a11y.announce(status)
    return {
        "status": status,
        "http_status": 200,
        "error_code": None,
        "retryable": False,
        "aria_busy": False,
        "announcement": announcement,
        "focus": announcement["focus"],
    }


def _present_record(
    record: ConsentRecord,
    *,
    current_policy_version: str,
    now: datetime,
) -> dict[str, Any]:
    state = classify_consent_state(
        record, current_policy_version=current_policy_version, now=now
    )
    scope = build_plain_language_scope(record)
    source = build_plain_language_source(record)
    revoke_consequences = build_plain_language_revoke_consequences(
        record, status=state["status"]
    )
    return {
        "grant_id": record.grant_id,
        "purpose": record.purpose,
        "purpose_title": PURPOSE_SPECS[record.purpose]["title"],
        "section_id": PURPOSE_SPECS[record.purpose]["section_id"],
        "recorded_decision": record.recorded_decision,
        "status": state["status"],
        "authorized": state["authorized"],
        "authorizes_work_execution": state["authorizes_work_execution"],
        "reason": state["reason"],
        "reconsent_required": state["reconsent_required"],
        "plain_status": state["plain_status"],
        "status_badge": state["badge"],
        "scope": scope,
        "source": source,
        "revoke_consequences": revoke_consequences,
        "effective_at": record.effective_at,
        "expires_at": record.expires_at,
        "withdrawn_at": record.withdrawn_at,
    }


def _assert_no_foreign_records(records: Sequence[ConsentRecord], tenant_id: str) -> None:
    for rec in records:
        if rec.tenant_id != tenant_id:
            raise ConsentInterfaceSecurityError(
                "cross_tenant_record",
                "consent interface rejected a cross-tenant record before rendering",
            )


class ConsentInterfaceController:
    """Stateful session controller for the E15-18 consent interface."""

    def __init__(
        self,
        *,
        tenant_id: str | None,
        membership: Mapping[str, Any] | None,
        scopes: Sequence[str] | set[str] | frozenset[str],
        current_policy_version: str,
        now: str,
        records: Sequence[ConsentRecord | Mapping[str, Any]] = (),
        dispatch_sink: WorkloadDispatchSink | None = None,
    ) -> None:
        self._tenant_id = tenant_id
        self._membership = dict(membership) if isinstance(membership, Mapping) else None
        self._scopes = frozenset(scopes)
        self._current_policy_version = current_policy_version
        self._now = _parse_utc(now, "now")
        self._dispatch_sink = dispatch_sink or WorkloadDispatchSink()
        self._records: list[ConsentRecord] = []
        for item in records:
            rec = item if isinstance(item, ConsentRecord) else ConsentRecord.from_dict(item)
            self._records.append(rec)

    @property
    def dispatch_sink(self) -> WorkloadDispatchSink:
        return self._dispatch_sink

    @property
    def records(self) -> tuple[ConsentRecord, ...]:
        return tuple(self._records)

    def swap_tenant(
        self,
        new_tenant_id: str | None,
        *,
        membership: Mapping[str, Any] | None,
        scopes: Sequence[str] | set[str] | frozenset[str],
        records: Sequence[ConsentRecord | Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        """Switch active tenant, purge prior-tenant records, and re-authorize fail-closed."""
        self._tenant_id = new_tenant_id
        self._membership = dict(membership) if isinstance(membership, Mapping) else None
        self._scopes = frozenset(scopes)
        self._records = [
            item if isinstance(item, ConsentRecord) else ConsentRecord.from_dict(item)
            for item in records
        ]
        return self.view()

    def view(
        self,
        url_or_query: str | Mapping[str, str] | None = None,
        *,
        loading: bool = False,
        elapsed_ms: int = 0,
        http_status: int = 200,
        error_code: str | None = None,
    ) -> dict[str, Any]:
        """Render the consent interface view (never emits workload dispatch requests)."""
        if isinstance(url_or_query, str) and url_or_query.startswith("/"):
            query_state = parse_consent_url(url_or_query)
        else:
            query_state = parse_consent_query(url_or_query)

        access = evaluate_consent_access(
            current_tenant_id=self._tenant_id,
            membership=self._membership,
            scopes=self._scopes,
            require_write=False,
        )

        if not access["allowed"] or loading or http_status >= 400:
            boundary = resolve_boundary_state(
                access=access,
                item_count=0,
                loading=loading,
                elapsed_ms=elapsed_ms,
                http_status=http_status,
                error_code=error_code,
            )
            self._dispatch_sink.assert_no_dispatch()
            return {
                "contract_version": CONTRACT_VERSION,
                "route": ROUTE_PATH,
                "plane": PLANE.value,
                "collection": COLLECTION,
                "query_state": {
                    "purpose": query_state.purpose,
                    "status": query_state.status,
                    "scope_level": query_state.scope_level,
                    "sort": query_state.sort,
                    "order": query_state.order,
                    "url": query_state.to_url(),
                },
                "access": access,
                "boundary": boundary,
                "headings": [dict(h) for h in SECTION_HEADINGS[:1]],
                "sections": {
                    PURPOSE_PASSIVE_DISCOVERY: {
                        "title": PURPOSE_SPECS[PURPOSE_PASSIVE_DISCOVERY]["title"],
                        "authorizes_work_execution": False,
                        "separate_workload_opt_in_required": True,
                        "items": [],
                    },
                    PURPOSE_COMPUTE_PARTICIPATION: {
                        "title": PURPOSE_SPECS[PURPOSE_COMPUTE_PARTICIPATION]["title"],
                        "authorizes_work_execution": True,
                        "separate_workload_opt_in_required": True,
                        "opt_in_default_checked": False,
                        "items": [],
                    },
                },
                "items": [],
                "stale_consent_banner": None,
                "a11y": shell_a11y.a11y_contract(),
                "workload_dispatch": {
                    "emitted_count": self._dispatch_sink.count,
                    "emitted_requests": list(self._dispatch_sink.requests),
                    "compute_dispatch_on_view": False,
                    "compute_dispatch_on_refuse": False,
                },
                "capabilities": {
                    "passive_discovery_only": True,
                    "workload_opt_in_separate": True,
                    "workload_dispatch_on_consent_ui": False,
                    "catalog_writes_allowed": False,
                    "allowed_actions": [],
                },
            }

        assert self._tenant_id is not None
        _assert_no_foreign_records(self._records, self._tenant_id)

        presented_all = [
            _present_record(
                rec,
                current_policy_version=self._current_policy_version,
                now=self._now,
            )
            for rec in self._records
        ]

        filtered = [
            item
            for item in presented_all
            if (query_state.purpose == "all" or item["purpose"] == query_state.purpose)
            and (query_state.status == "all" or item["status"] == query_state.status)
            and (
                query_state.scope_level == "all"
                or item["scope"]["scope_type"] == query_state.scope_level
            )
        ]

        reverse = query_state.order == "desc"
        filtered.sort(key=lambda item: (item[query_state.sort], item["grant_id"]), reverse=reverse)

        passive_items = [i for i in filtered if i["purpose"] == PURPOSE_PASSIVE_DISCOVERY]
        compute_items = [i for i in filtered if i["purpose"] == PURPOSE_COMPUTE_PARTICIPATION]
        stale_items = [i for i in presented_all if i["status"] == "stale"]
        stale_banner = (
            {
                "visible": True,
                "count": len(stale_items),
                "message": (
                    "One or more consent grants are stale due to an updated policy notice or "
                    "future effective time and fail closed until re-consented."
                ),
            }
            if stale_items
            else None
        )

        boundary = resolve_boundary_state(
            access=access,
            item_count=len(filtered),
            loading=False,
            elapsed_ms=elapsed_ms,
            http_status=200,
        )
        self._dispatch_sink.assert_no_dispatch()

        can_write = bool(access.get("can_write"))
        return {
            "contract_version": CONTRACT_VERSION,
            "route": ROUTE_PATH,
            "plane": PLANE.value,
            "collection": COLLECTION,
            "current_policy_version": self._current_policy_version,
            "now": _format_utc(self._now),
            "query_state": {
                "purpose": query_state.purpose,
                "status": query_state.status,
                "scope_level": query_state.scope_level,
                "sort": query_state.sort,
                "order": query_state.order,
                "url": query_state.to_url(),
            },
            "access": access,
            "boundary": boundary,
            "headings": [dict(h) for h in SECTION_HEADINGS],
            "sections": {
                PURPOSE_PASSIVE_DISCOVERY: {
                    "title": PURPOSE_SPECS[PURPOSE_PASSIVE_DISCOVERY]["title"],
                    "section_id": PURPOSE_SPECS[PURPOSE_PASSIVE_DISCOVERY]["section_id"],
                    "authorizes_work_execution": False,
                    "separate_workload_opt_in_required": True,
                    "plain_explanation": PURPOSE_SPECS[PURPOSE_PASSIVE_DISCOVERY][
                        "scope_plain_description"
                    ],
                    "workload_boundary_note": PURPOSE_SPECS[PURPOSE_PASSIVE_DISCOVERY][
                        "excluded_description"
                    ],
                    "items": passive_items,
                },
                PURPOSE_COMPUTE_PARTICIPATION: {
                    "title": PURPOSE_SPECS[PURPOSE_COMPUTE_PARTICIPATION]["title"],
                    "section_id": PURPOSE_SPECS[PURPOSE_COMPUTE_PARTICIPATION]["section_id"],
                    "authorizes_work_execution": True,
                    "separate_workload_opt_in_required": True,
                    "opt_in_default_checked": False,
                    "plain_explanation": PURPOSE_SPECS[PURPOSE_COMPUTE_PARTICIPATION][
                        "scope_plain_description"
                    ],
                    "workload_boundary_note": PURPOSE_SPECS[PURPOSE_COMPUTE_PARTICIPATION][
                        "excluded_description"
                    ],
                    "items": compute_items,
                },
            },
            "items": filtered,
            "stale_consent_banner": stale_banner,
            "a11y": shell_a11y.a11y_contract(),
            "workload_dispatch": {
                "emitted_count": self._dispatch_sink.count,
                "emitted_requests": list(self._dispatch_sink.requests),
                "compute_dispatch_on_view": False,
                "compute_dispatch_on_refuse": False,
            },
            "capabilities": {
                "passive_discovery_only": True,
                "workload_opt_in_separate": True,
                "workload_dispatch_on_consent_ui": False,
                "catalog_writes_allowed": False,
                "allowed_actions": ["grant", "deny", "revoke"] if can_write else [],
            },
        }

    def _require_write_access(self) -> None:
        access = evaluate_consent_access(
            current_tenant_id=self._tenant_id,
            membership=self._membership,
            scopes=self._scopes,
            require_write=True,
        )
        if not access["allowed"]:
            raise ConsentInterfaceSecurityError(
                str(access["code"]), str(access["message"])
            )

    def grant_consent(
        self,
        *,
        grant_id: str,
        purpose: Any,
        scope_type: str,
        source: Mapping[str, Any],
        selection_key: str | None = None,
        device_label: str | None = None,
        expires_at: str | None = None,
        confirmed: bool = True,
        explicit_compute_opt_in: bool = False,
        bundle_with_compute: bool = False,
        grace_period_hours: int | None = None,
    ) -> dict[str, Any]:
        """Record an explicit consent grant without dispatching any compute workload."""
        self._require_write_access()
        if bundle_with_compute or not isinstance(purpose, str):
            raise ConsentInterfaceSecurityError(
                "bundled_consent_forbidden",
                "passive discovery consent and compute workload opt-in cannot be bundled",
            )
        if purpose not in PURPOSE_SPECS:
            raise ConsentInterfaceValidationError("unknown_purpose", f"unsupported purpose {purpose!r}")
        if not confirmed:
            raise ConsentInterfaceValidationError(
                "confirmation_required", "explicit confirmation is required to grant consent"
            )
        if purpose == PURPOSE_COMPUTE_PARTICIPATION and not explicit_compute_opt_in:
            raise ConsentInterfaceSecurityError(
                "explicit_workload_opt_in_required",
                "BOINC/Folding@home compute participation requires separate explicit opt-in confirmation",
            )
        if any(r.grant_id == grant_id for r in self._records):
            raise ConsentInterfaceValidationError("duplicate_grant_id", f"duplicate grant_id {grant_id!r}")

        assert self._tenant_id is not None
        rec = ConsentRecord.from_dict(
            {
                "grant_id": grant_id,
                "tenant_id": self._tenant_id,
                "purpose": purpose,
                "categories": list(PURPOSE_SPECS[purpose]["categories"]),
                "scope_type": scope_type,
                "selection_key": selection_key,
                "device_label": device_label,
                "policy_version": self._current_policy_version,
                "recorded_decision": "granted",
                "effective_at": _format_utc(self._now),
                "expires_at": expires_at,
                "source": source,
                "grace_period_hours": grace_period_hours,
            }
        )
        self._records.append(rec)
        self._dispatch_sink.assert_no_dispatch()
        return {
            "action": "grant",
            "record": _present_record(
                rec, current_policy_version=self._current_policy_version, now=self._now
            ),
            "announcement": shell_a11y.announce("ready"),
            "workload_requests_emitted": self._dispatch_sink.count,
        }

    def deny_consent(
        self,
        *,
        grant_id: str,
        purpose: str,
        scope_type: str,
        source: Mapping[str, Any],
        selection_key: str | None = None,
        device_label: str | None = None,
    ) -> dict[str, Any]:
        """Record an explicit consent refusal/denial; emits zero workload requests."""
        self._require_write_access()
        if purpose not in PURPOSE_SPECS:
            raise ConsentInterfaceValidationError("unknown_purpose", f"unsupported purpose {purpose!r}")
        if any(r.grant_id == grant_id for r in self._records):
            raise ConsentInterfaceValidationError("duplicate_grant_id", f"duplicate grant_id {grant_id!r}")

        assert self._tenant_id is not None
        rec = ConsentRecord.from_dict(
            {
                "grant_id": grant_id,
                "tenant_id": self._tenant_id,
                "purpose": purpose,
                "categories": list(PURPOSE_SPECS[purpose]["categories"]),
                "scope_type": scope_type,
                "selection_key": selection_key,
                "device_label": device_label,
                "policy_version": self._current_policy_version,
                "recorded_decision": "denied",
                "effective_at": _format_utc(self._now),
                "source": source,
            }
        )
        self._records.append(rec)
        self._dispatch_sink.assert_no_dispatch()
        return {
            "action": "deny",
            "record": _present_record(
                rec, current_policy_version=self._current_policy_version, now=self._now
            ),
            "announcement": shell_a11y.announce("ready"),
            "workload_requests_emitted": self._dispatch_sink.count,
        }

    def revoke_consent(
        self,
        grant_id: str,
        *,
        confirmed: bool = False,
        at: str | None = None,
    ) -> dict[str, Any]:
        """Revoke an existing grant while retaining its historical record."""
        self._require_write_access()
        if not confirmed:
            raise ConsentInterfaceValidationError(
                "revocation_confirmation_required",
                "explicit confirmation after viewing consequences is required to revoke consent",
            )
        assert self._tenant_id is not None
        _assert_no_foreign_records(self._records, self._tenant_id)

        idx = next((i for i, r in enumerate(self._records) if r.grant_id == grant_id), None)
        if idx is None:
            raise ConsentInterfaceValidationError("grant_not_found", f"unknown grant_id {grant_id!r}")

        existing = self._records[idx]
        if existing.recorded_decision == "denied":
            raise ConsentInterfaceValidationError(
                "cannot_revoke_refused_consent",
                "an explicitly refused consent record is not active and cannot be revoked",
            )

        revoke_dt = _parse_utc(at, "at") if at is not None else self._now
        if existing.withdrawn_at is not None and revoke_dt >= _parse_utc(existing.withdrawn_at):
            # Idempotent presentation when already withdrawn at or before revoke_dt.
            presented = _present_record(
                existing, current_policy_version=self._current_policy_version, now=revoke_dt
            )
            self._dispatch_sink.assert_no_dispatch()
            return {
                "action": "revoke",
                "idempotent": True,
                "history_retained": True,
                "record": presented,
                "consequences": presented["revoke_consequences"],
                "workload_requests_emitted": self._dispatch_sink.count,
            }

        updated = replace(existing, withdrawn_at=_format_utc(revoke_dt))
        self._records[idx] = updated
        presented = _present_record(
            updated, current_policy_version=self._current_policy_version, now=revoke_dt
        )
        self._dispatch_sink.assert_no_dispatch()
        return {
            "action": "revoke",
            "idempotent": False,
            "history_retained": True,
            "record": presented,
            "consequences": presented["revoke_consequences"],
            "workload_requests_emitted": self._dispatch_sink.count,
        }


def load_fixture(path: Path) -> dict[str, Any]:
    """Load a synthetic fixture JSON document and assert its synthetic marker."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("synthetic") is not True:
        raise ConsentInterfaceValidationError(
            "invalid_fixture", "fixture must declare synthetic: true"
        )
    return data


def render_purpose_table() -> str:
    """Render the purpose separation table as Markdown."""
    lines = [
        "| purpose | categories | authorizes work | separate workload opt-in | revoke summary |",
        "|---|---|---|---|---|",
    ]
    for purpose in PURPOSES:
        spec = PURPOSE_SPECS[purpose]
        cats = ", ".join(f"`{c}`" for c in spec["categories"])
        work = "yes" if spec["authorizes_work_execution"] else "no"
        separate = "yes" if spec["separate_workload_opt_in_required"] else "no"
        lines.append(
            f"| `{purpose}` | {cats} | {work} | {separate} | {spec['revoke_short_summary']} |"
        )
    return "\n".join(lines)


def render_boundary_table() -> str:
    """Render the WCAG 2.2 AA boundary table as Markdown."""
    lines = [
        "| state | input | boundary | politeness | aria_busy |",
        "|---|---|---|---|---|",
    ]
    for row in BOUNDARY_TABLE_SPECS:
        lines.append(
            f"| `{row['state']}` | {row['input']} | {row['boundary']} | "
            f"{row['politeness']} | {row['aria_busy']} |"
        )
    return "\n".join(lines)


def render_case_table(cases: Sequence[Mapping[str, Any]]) -> str:
    """Render the synthetic fixture case table as Markdown."""
    lines = [
        "| case | kind | expected highlights |",
        "|---|---|---|",
    ]
    for case in cases:
        lines.append(
            f"| `{case['id']}` | {case['kind']} | {case['highlights']} |"
        )
    return "\n".join(lines)
