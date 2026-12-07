"""Authorized management status & read-only diagnostics view model (E15-17, UAD-E15-WP17-T01, #1150).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/admin/interface/`` so full-repo pytest runs never collide.

Enforces the E15-17 administrative interface contract on the private
user/device plane (``user_data``):

- **Fail-closed authorization**: non-admins (``member``, ``viewer``,
  ``operator``, ``auditor``, ``billing``, ``guest``, unknown roles),
  ``collector_service`` principals, expired/revoked/unauthenticated sessions,
  revoked/expired/missing memberships, inactive organizations, missing
  ``tenant:admin`` scope, and cross-tenant/cross-org requests are denied
  before any admin status or diagnostic data is fetched or rendered.
- **Authoritative org/role evaluation**: role is derived from authoritative
  organization membership state, not token claims alone; a demoted or
  cross-org caller fails closed immediately.
- **Redacted read-only queue diagnostics**: aggregate queue counters and
  diagnostic rows strip private/raw keys (``raw_payload``, ``raw_excerpt``,
  ``serial_number``, ``udid``, ``mac_address``, ``lease_token``,
  ``payload_digest``, ``device_id``, ``tenant_id``, credentials) into
  ``withheld_fields``, scrub inline UUIDs/emails/IPs/MACs/long hex/secrets,
  preserve source lineage and explicit uncertainty (``unverified_fields``,
  ``unknown`` timestamps), and flag tampered non-observation queue kinds.
- **Out-of-scope destructive operations**: destructive operations are always
  refused; only explicitly reviewed, bounded, non-destructive workflows with
  verified approval metadata and explicit confirmation can pass the gate.
- **Passive-only & WCAG 2.2 AA**: zero compute dispatch, three-collections
  separation, URL-safe non-private query state, polite/assertive live regions,
  non-color-only status semantics, 44 px targets, and 640/1024 px breakpoints.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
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
    ERROR_CATALOG,
    Plane,
    validate_tenant_id,
)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

CONTRACT_VERSION = "1.0.0"
PAGE_TITLE = "Administrative status and diagnostics"
PAGE_HEADING_ID = "admin-interface-heading"
MAIN_LANDMARK = "main-content"
TENANT_PLANE = Plane.PRIVATE_USER_DEVICE.value
COLLECTION = "user_data"
REQUIRED_ADMIN_SCOPE = "tenant:admin"
SLOW_THRESHOLD_MS = 1500
DEFAULT_STALE_AFTER_SECONDS = 86400
MAX_QUERY_STRING_LENGTH = 512
MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 25
MAX_SUMMARY_LENGTH = 120

MIN_INSTANT = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_INSTANT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
_EXPLICIT_INSTANT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$"
)

ADMIN_ROLES = frozenset({"owner", "admin"})
NONADMIN_ROLES = frozenset(
    {"member", "viewer", "operator", "auditor", "billing", "guest"}
)
ALL_ROLES = ADMIN_ROLES | NONADMIN_ROLES
PRINCIPAL_KINDS = frozenset({"interactive_user", "collector_service"})
SESSION_STATUSES = frozenset({"active", "expired", "revoked", "unauthenticated"})
MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})
ORG_STATUSES = frozenset({"active", "suspended", "archived"})

QUEUE_STAGES = frozenset(
    {
        "receive",
        "validate_seal",
        "persist_raw",
        "queue_publish",
        "normalize",
        "project",
        "dead_letter",
    }
)
QUEUE_ITEM_STATUSES = frozenset({"ready", "leased", "backoff", "dead_lettered"})
SOURCE_NAMESPACES = frozenset({"boinc", "fah", "osquery", "fleet", "other"})
ERROR_CLASSES = frozenset(
    {
        "schema_violation",
        "auth_failure",
        "digest_mismatch",
        "workload_key",
        "retry_exhausted",
        "store_unavailable",
        "other",
    }
)
RAW_REF_STATUSES = frozenset({"present", "expired", "withheld", "unknown"})
COVERAGE_VALUES = frozenset({"complete", "partial", "unknown"})
RESPONSE_STATUSES = frozenset({"ok", "partial", "empty", "loading", "error"})

ALLOWED_QUERY_KEYS = frozenset(
    {"section", "stage", "source_namespace", "status", "sort", "order", "page_size"}
)
ALLOWED_SECTIONS = frozenset(
    {"all", "management_status", "queue_diagnostics", "reviewed_workflows"}
)
ALLOWED_SORTS = frozenset(
    {"observed_at", "ingested_at", "attempts_used", "stage", "status"}
)
ORDER_VALUES = frozenset({"asc", "desc"})

DESTRUCTIVE_OPERATIONS = frozenset(
    {
        "delete_tenant",
        "purge_user_data",
        "wipe_device",
        "drop_catalog_table",
        "truncate_queue",
        "bulk_delete_records",
        "force_revoke_all_sessions",
        "modify_catalog_directly",
        "trigger_compute_workload",
        "disable_audit_log",
    }
)

REVIEWED_WORKFLOWS: dict[str, dict[str, Any]] = {
    "reviewed_dead_letter_requeue": {
        "workflow_id": "reviewed_dead_letter_requeue",
        "title": "Requeue corrected dead-letter item",
        "destructive": False,
        "bounded": True,
        "max_attempts": 3,
        "required_roles": ("owner", "admin"),
        "required_scope": REQUIRED_ADMIN_SCOPE,
        "requires_confirmation": True,
        "scope_note": "Bounded E12-14 recovery with corrected digest; no raw payload mutation.",
    },
    "reviewed_diagnostics_export_request": {
        "workflow_id": "reviewed_diagnostics_export_request",
        "title": "Request redacted diagnostics bundle",
        "destructive": False,
        "bounded": True,
        "max_attempts": 1,
        "required_roles": ("owner", "admin"),
        "required_scope": REQUIRED_ADMIN_SCOPE,
        "requires_confirmation": True,
        "scope_note": "Read-only redacted bundle; excludes raw payloads and device serials.",
    },
}

FORBIDDEN_DIAGNOSTIC_KEYS = frozenset(
    set(shell_security.FORBIDDEN_PRIVATE_KEYS)
    | {
        "deviceuuid",
        "hostname",
        "ip",
        "ipaddress",
        "leasetoken",
        "ownerid",
        "payloadbytes",
        "payloaddigest",
        "rawdata",
        "rawexcerpt",
        "rawrefid",
        "sourcerecordid",
        "sql",
        "stacktrace",
        "subjectid",
        "traceback",
        "userid",
        "username",
    }
)

_OPAQUE_HANDLE_RE = re.compile(
    r"\b(?:dev|tnt|usr|enr|inst|obs|sess)_[0-9a-zA-Z_-]{6,}\b", re.IGNORECASE
)
_PRIVATE_KEY_ASSIGN_RE = re.compile(
    r"(?i)\b(?:(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|"
    r"authorization|bearer|credential|lease[_-]?token|private[_-]?key)\s*[:=]\s*\S+"
    r"|bearer\s+\S+)"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b"
)
_EMAIL_RE = re.compile(r"\b[^@\s]+@[^@\s]+\.[^@\s]+\b")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_PRIVATE_VALUE_PREFIX_RE = re.compile(
    r"(?i)(?:serial|tenant|org|device|unit|udid|enrollment|email|token|secret|"
    r"credential|session|mac|hostname|ip|raw_payload|raw_value)\s*[:=]"
)
_QUERY_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

DENIAL_HTTP_STATUS = {
    "unauthenticated": 401,
    "session_expired": 401,
    "session_revoked": 401,
    "collector_principal_forbidden": 403,
    "tenant_mismatch": 403,
    "organization_inactive": 403,
    "organization_mismatch": 403,
    "membership_revoked": 403,
    "membership_expired": 403,
    "membership_missing": 403,
    "nonadmin_role": 403,
    "missing_admin_scope": 403,
    "destructive_operation_out_of_scope": 403,
    "workflow_not_in_allowlist": 403,
    "workflow_not_reviewed": 403,
    "confirmation_required": 400,
}

DENIAL_ERROR_CODES = {
    "unauthenticated": "UAD_AUTH_UNAUTHENTICATED",
    "session_expired": "UAD_AUTH_UNAUTHENTICATED",
    "session_revoked": "UAD_AUTH_UNAUTHENTICATED",
    "collector_principal_forbidden": "UAD_AUTH_FORBIDDEN",
    "tenant_mismatch": "UAD_AUTH_TENANT_MISMATCH",
    "organization_inactive": "UAD_AUTH_FORBIDDEN",
    "organization_mismatch": "UAD_AUTH_FORBIDDEN",
    "membership_revoked": "UAD_AUTH_FORBIDDEN",
    "membership_expired": "UAD_AUTH_FORBIDDEN",
    "membership_missing": "UAD_AUTH_FORBIDDEN",
    "nonadmin_role": "UAD_AUTH_FORBIDDEN",
    "missing_admin_scope": "UAD_AUTH_FORBIDDEN",
    "destructive_operation_out_of_scope": "UAD_AUTH_FORBIDDEN",
    "workflow_not_in_allowlist": "UAD_AUTH_FORBIDDEN",
    "workflow_not_reviewed": "UAD_AUTH_FORBIDDEN",
    "confirmation_required": "UAD_REQ_INVALID_FORMAT",
}

DEFAULT_STATUS_CODE = {
    400: "UAD_REQ_INVALID_FORMAT",
    401: "UAD_AUTH_UNAUTHENTICATED",
    403: "UAD_AUTH_FORBIDDEN",
    404: "UAD_RESOURCE_NOT_FOUND",
    429: "UAD_RATE_LIMITED",
    500: "UAD_INTERNAL",
    503: "UAD_DEPENDENCY_UNAVAILABLE",
}


class AdminInterfaceContractError(ValueError):
    """Raised when a route, query, or payload violates the E15-17 contract."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class AdminInterfaceSecurityError(AdminInterfaceContractError):
    """Raised when URL state, tenant isolation, or privacy boundaries are violated."""


@dataclass(frozen=True)
class AdminRouteSpec:
    """One admin dashboard route and its plane/scope contract."""

    name: str
    template: str
    plane: Plane
    collection: str
    required_scope: str
    read_only: bool
    title: str


ROUTE_SPECS: tuple[AdminRouteSpec, ...] = (
    AdminRouteSpec(
        name="admin-overview",
        template="/admin",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection=COLLECTION,
        required_scope=REQUIRED_ADMIN_SCOPE,
        read_only=True,
        title="Admin overview",
    ),
    AdminRouteSpec(
        name="admin-status",
        template="/admin/status",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection=COLLECTION,
        required_scope=REQUIRED_ADMIN_SCOPE,
        read_only=True,
        title="Management status",
    ),
    AdminRouteSpec(
        name="admin-diagnostics",
        template="/admin/diagnostics",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection=COLLECTION,
        required_scope=REQUIRED_ADMIN_SCOPE,
        read_only=True,
        title="Queue diagnostics",
    ),
    AdminRouteSpec(
        name="admin-workflows",
        template="/admin/workflows",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection=COLLECTION,
        required_scope=REQUIRED_ADMIN_SCOPE,
        read_only=True,
        title="Reviewed workflows",
    ),
)
_ROUTES_BY_PATH = {spec.template: spec for spec in ROUTE_SPECS}


@dataclass(frozen=True)
class AdminQueryState:
    """URL-safe non-private query state for the admin interface."""

    section: str = "all"
    stage: str | None = None
    source_namespace: str | None = None
    status: str | None = None
    sort: str = "observed_at"
    order: str = "desc"
    page_size: int = DEFAULT_PAGE_SIZE

    def to_query(self) -> str:
        """Return canonical URL query string without private fields."""
        pairs: list[tuple[str, str]] = []
        if self.section != "all":
            pairs.append(("section", self.section))
        if self.stage is not None:
            pairs.append(("stage", self.stage))
        if self.source_namespace is not None:
            pairs.append(("source_namespace", self.source_namespace))
        if self.status is not None:
            pairs.append(("status", self.status))
        if self.sort != "observed_at":
            pairs.append(("sort", self.sort))
        if self.order != "desc":
            pairs.append(("order", self.order))
        if self.page_size != DEFAULT_PAGE_SIZE:
            pairs.append(("page_size", str(self.page_size)))
        return urlencode(sorted(pairs), quote_via=quote)


@dataclass(frozen=True)
class AdminAccessDecision:
    """Fail-closed authorization decision before fetching admin data."""

    allowed: bool
    status: str  # "authorized" | "denied"
    http_status: int
    error_code: str | None
    reason: str
    derived_role: str | None
    safe_message: str
    fetch_executed: bool
    aria: dict[str, Any]


def parse_utc_instant(value: Any, *, field_name: str, allow_none: bool = False) -> datetime | None:
    """Parse an explicit-offset ISO-8601 timestamp and normalize to UTC."""
    if value is None:
        if allow_none:
            return None
        raise AdminInterfaceContractError("invalid_timestamp", f"{field_name} must not be null")
    if not isinstance(value, str) or not _EXPLICIT_INSTANT_RE.fullmatch(value):
        raise AdminInterfaceContractError(
            "invalid_timestamp", f"{field_name} must be explicit UTC/offset ISO-8601"
        )
    normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized).astimezone(timezone.utc)
    except ValueError as exc:
        raise AdminInterfaceContractError(
            "invalid_timestamp", f"{field_name} is not a valid ISO-8601 timestamp"
        ) from exc
    if dt < MIN_INSTANT or dt > MAX_INSTANT:
        raise AdminInterfaceContractError(
            "invalid_timestamp", f"{field_name} is outside supported bounds"
        )
    return dt


def format_utc_instant(dt: datetime | None) -> str | None:
    """Render a UTC datetime as canonical ``...Z`` string."""
    if dt is None:
        return None
    utc_dt = dt.astimezone(timezone.utc)
    if utc_dt.microsecond:
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc_dt.microsecond:06d}".rstrip("0") + "Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _assert_safe_query_value(key: str, value: str) -> None:
    if not value or not value.strip():
        raise AdminInterfaceContractError("empty_query_value", f"{key} must not be empty")
    if len(value) > 128:
        raise AdminInterfaceContractError("query_value_too_long", f"{key} exceeds max length")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise AdminInterfaceSecurityError("query_control_char", f"{key} has control characters")
    if (
        shell_security.private_value_kind(value) is not None
        or _OPAQUE_HANDLE_RE.search(value) is not None
        or _PRIVATE_VALUE_PREFIX_RE.search(value) is not None
    ):
        raise AdminInterfaceSecurityError(
            "private_value_in_url", f"{key} must not contain private identifiers"
        )


def parse_admin_path(path: str) -> tuple[AdminRouteSpec, AdminQueryState]:
    """Validate and parse an admin dashboard route and URL-safe query state."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(ch.isspace() for ch in path)
    ):
        raise AdminInterfaceContractError(
            "invalid_path", "route must be an absolute path without whitespace or fragments"
        )
    raw_base, sep, raw_query = path.partition("?")
    if any(segment in {".", ".."} for segment in raw_base.split("/")):
        raise AdminInterfaceSecurityError("invalid_path", "path traversal is not allowed")

    normalized_base = raw_base.rstrip("/") or "/"
    for segment in normalized_base.split("/"):
        if segment and (
            shell_security.private_value_kind(segment) is not None
            or _OPAQUE_HANDLE_RE.search(segment) is not None
        ):
            raise AdminInterfaceSecurityError(
                "private_value_in_url", "route path must never carry tenant or device identifiers"
            )

    route = _ROUTES_BY_PATH.get(normalized_base)
    if route is None:
        raise AdminInterfaceContractError("unknown_route", f"unknown admin route {normalized_base!r}")

    if not sep or not raw_query:
        return route, AdminQueryState()
    if len(raw_query) > MAX_QUERY_STRING_LENGTH:
        raise AdminInterfaceContractError("query_too_long", "query string exceeds maximum length")

    parsed: dict[str, str] = {}
    for key, value in parse_qsl(raw_query, keep_blank_values=True, strict_parsing=False):
        if key in parsed:
            raise AdminInterfaceContractError("duplicate_query_key", f"duplicate query key {key!r}")
        if (
            shell_security.normalize_key(key) in FORBIDDEN_DIAGNOSTIC_KEYS
            or key not in ALLOWED_QUERY_KEYS
        ):
            if shell_security.normalize_key(key) in FORBIDDEN_DIAGNOSTIC_KEYS:
                raise AdminInterfaceSecurityError(
                    "forbidden_query_key", f"{key!r} is forbidden in URL query state"
                )
            raise AdminInterfaceContractError("unknown_query_key", f"unsupported query key {key!r}")
        _assert_safe_query_value(key, value)
        parsed[key] = value

    section = parsed.get("section", "all")
    if section not in ALLOWED_SECTIONS:
        raise AdminInterfaceContractError("invalid_section", f"unsupported section {section!r}")

    stage = parsed.get("stage")
    if stage is not None and stage not in QUEUE_STAGES:
        raise AdminInterfaceContractError("invalid_stage", f"unsupported stage {stage!r}")

    source_namespace = parsed.get("source_namespace")
    if source_namespace is not None and source_namespace not in SOURCE_NAMESPACES:
        raise AdminInterfaceContractError(
            "invalid_source_namespace", f"unsupported source_namespace {source_namespace!r}"
        )

    status = parsed.get("status")
    if status is not None and status not in QUEUE_ITEM_STATUSES:
        raise AdminInterfaceContractError("invalid_status", f"unsupported status {status!r}")

    sort = parsed.get("sort", "observed_at")
    if sort not in ALLOWED_SORTS:
        raise AdminInterfaceContractError("invalid_sort", f"unsupported sort {sort!r}")

    order = parsed.get("order", "desc")
    if order not in ORDER_VALUES:
        raise AdminInterfaceContractError("invalid_order", f"unsupported order {order!r}")

    page_size = DEFAULT_PAGE_SIZE
    if "page_size" in parsed:
        if not parsed["page_size"].isdigit():
            raise AdminInterfaceContractError("invalid_page_size", "page_size must be an integer")
        page_size = int(parsed["page_size"])
        if not 1 <= page_size <= MAX_PAGE_SIZE:
            raise AdminInterfaceContractError("invalid_page_size", "page_size is out of bounds")

    return route, AdminQueryState(
        section=section,
        stage=stage,
        source_namespace=source_namespace,
        status=status,
        sort=sort,
        order=order,
        page_size=page_size,
    )


def scrub_diagnostic_text(text: Any, *, max_length: int = MAX_SUMMARY_LENGTH) -> str:
    """Scrub private identifiers, IPs, digests, and credentials from diagnostic text."""
    if not isinstance(text, str):
        return "[REDACTED_NONTEXT]"
    cleaned = text.strip()
    cleaned = _PRIVATE_KEY_ASSIGN_RE.sub("[REDACTED_CREDENTIAL]", cleaned)
    cleaned = _UUID_RE.sub("[REDACTED_UUID]", cleaned)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _MAC_RE.sub("[REDACTED_MAC]", cleaned)
    cleaned = _IPV4_RE.sub("[REDACTED_IP]", cleaned)
    cleaned = _IPV6_RE.sub("[REDACTED_IP]", cleaned)
    cleaned = _OPAQUE_HANDLE_RE.sub("[REDACTED_HANDLE]", cleaned)
    cleaned = _LONG_HEX_RE.sub("[REDACTED_HEX]", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 3].rstrip() + "..."
    return cleaned


def _deny(reason: str, *, derived_role: str | None = None) -> AdminAccessDecision:
    http_status = DENIAL_HTTP_STATUS[reason]
    error_code = DENIAL_ERROR_CODES[reason]
    spec = ERROR_CATALOG[error_code]
    announcement = shell_a11y.announce("denied", error_code)
    return AdminAccessDecision(
        allowed=False,
        status="denied",
        http_status=http_status,
        error_code=error_code,
        reason=reason,
        derived_role=derived_role,
        safe_message=spec.default_message,
        fetch_executed=False,
        aria={
            "role": announcement["role"],
            "aria_live": announcement["aria_live"],
            "aria_atomic": True,
            "message": spec.default_message,
            "focus": announcement["focus"],
        },
    )


def evaluate_admin_access(
    context: Mapping[str, Any],
    *,
    current_tenant_id: str,
    now: str,
) -> AdminAccessDecision:
    """Evaluate fail-closed admin access over org, role, membership, and session state."""
    validate_tenant_id(current_tenant_id)
    now_dt = parse_utc_instant(now, field_name="now")
    assert now_dt is not None

    if not isinstance(context, Mapping):
        raise AdminInterfaceContractError("invalid_context", "auth context must be a mapping")

    principal = context.get("principal")
    session = context.get("session")
    organization = context.get("organization")
    membership = context.get("membership")

    if not isinstance(principal, Mapping) or not isinstance(session, Mapping):
        return _deny("unauthenticated")

    session_status = session.get("status", "unauthenticated")
    if session_status not in SESSION_STATUSES:
        raise AdminInterfaceContractError(
            "invalid_session_status", f"unknown session status {session_status!r}"
        )
    if session_status == "unauthenticated":
        return _deny("unauthenticated")
    if session_status == "revoked":
        return _deny("session_revoked")
    if session_status == "expired":
        return _deny("session_expired")

    expires_at = parse_utc_instant(session.get("expires_at"), field_name="session.expires_at")
    assert expires_at is not None
    if now_dt >= expires_at:
        return _deny("session_expired")

    principal_type = principal.get("principal_type")
    if principal_type not in PRINCIPAL_KINDS:
        raise AdminInterfaceContractError(
            "invalid_principal_type", f"unknown principal_type {principal_type!r}"
        )
    if principal_type == "collector_service":
        return _deny("collector_principal_forbidden")

    principal_tenant = principal.get("tenant_id")
    session_tenant = session.get("tenant_id", principal_tenant)
    if principal_tenant != current_tenant_id or session_tenant != current_tenant_id:
        return _deny("tenant_mismatch")

    if not isinstance(organization, Mapping):
        return _deny("organization_mismatch")
    if organization.get("tenant_id") != current_tenant_id:
        return _deny("tenant_mismatch")
    org_status = organization.get("status")
    if org_status not in ORG_STATUSES:
        raise AdminInterfaceContractError(
            "invalid_org_status", f"unknown organization status {org_status!r}"
        )
    if org_status != "active":
        return _deny("organization_inactive")

    if not isinstance(membership, Mapping):
        return _deny("membership_missing")
    if membership.get("tenant_id") != current_tenant_id:
        return _deny("tenant_mismatch")
    if membership.get("organization_id") != organization.get("organization_id"):
        return _deny("organization_mismatch")

    m_status = membership.get("status")
    if m_status not in MEMBERSHIP_STATUSES:
        raise AdminInterfaceContractError(
            "invalid_membership_status", f"unknown membership status {m_status!r}"
        )
    if m_status == "missing":
        return _deny("membership_missing")
    if m_status == "revoked":
        return _deny("membership_revoked")
    if m_status == "expired":
        return _deny("membership_expired")

    effective_to = parse_utc_instant(
        membership.get("effective_to"),
        field_name="membership.effective_to",
        allow_none=True,
    )
    if effective_to is not None and now_dt >= effective_to:
        return _deny("membership_expired")

    role = membership.get("role")
    if not isinstance(role, str) or not _QUERY_SLUG_RE.fullmatch(role):
        return _deny("nonadmin_role")
    if role not in ADMIN_ROLES:
        return _deny("nonadmin_role", derived_role=role)

    scopes = principal.get("scopes", ())
    if not isinstance(scopes, Sequence) or isinstance(scopes, (str, bytes)):
        raise AdminInterfaceContractError("invalid_scopes", "principal.scopes must be a sequence")
    if REQUIRED_ADMIN_SCOPE not in frozenset(scopes):
        return _deny("missing_admin_scope", derived_role=role)

    announcement = shell_a11y.announce("ready")
    return AdminAccessDecision(
        allowed=True,
        status="authorized",
        http_status=200,
        error_code=None,
        reason="authorized_admin",
        derived_role=role,
        safe_message="Authorized administrative read-only view.",
        fetch_executed=True,
        aria={
            "role": announcement["role"],
            "aria_live": announcement["aria_live"],
            "aria_atomic": True,
            "message": "Authorized administrative read-only view.",
            "focus": announcement["focus"],
        },
    )


def _strip_forbidden_keys(record: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Keep safe fields and return sorted withheld private/raw field names."""
    safe: dict[str, Any] = {}
    withheld: set[str] = set()
    for key, value in record.items():
        norm = shell_security.normalize_key(key)
        if norm in FORBIDDEN_DIAGNOSTIC_KEYS:
            withheld.add(str(key))
            continue
        if isinstance(value, Mapping):
            nested_private = shell_security.find_private_keys(value)
            if nested_private:
                withheld.update(nested_private)
                cleaned_nested = {
                    nk: nv
                    for nk, nv in value.items()
                    if shell_security.normalize_key(nk) not in FORBIDDEN_DIAGNOSTIC_KEYS
                }
                safe[key] = cleaned_nested
            else:
                safe[key] = dict(value)
        else:
            safe[key] = value
    return safe, sorted(withheld)


def _classify_freshness(
    refreshed_at: datetime | None,
    *,
    now_dt: datetime,
    stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
) -> tuple[int | None, str]:
    if refreshed_at is None:
        return None, "unknown"
    age = int((now_dt - refreshed_at).total_seconds())
    if age < 0:
        raise AdminInterfaceContractError(
            "future_refresh_timestamp", "refreshed_at cannot be in the future"
        )
    return age, ("stale" if age > stale_after_seconds else "fresh")


def _build_management_status(
    raw_status: Mapping[str, Any],
    *,
    organization: Mapping[str, Any],
    derived_role: str,
    now_dt: datetime,
) -> dict[str, Any]:
    if not isinstance(raw_status, Mapping):
        raise AdminInterfaceContractError(
            "invalid_management_status", "management_status must be a mapping"
        )
    collection = raw_status.get("collection", COLLECTION)
    if collection != COLLECTION:
        raise AdminInterfaceSecurityError(
            "invalid_collection_boundary",
            f"admin management status must remain inside {COLLECTION!r}",
        )
    safe_org_label = scrub_diagnostic_text(
        organization.get("display_name", "synthetic-organization"), max_length=64
    )

    refreshed_dt = parse_utc_instant(
        raw_status.get("refreshed_at"),
        field_name="management_status.refreshed_at",
        allow_none=True,
    )
    age_seconds, freshness = _classify_freshness(refreshed_dt, now_dt=now_dt)

    coverage = raw_status.get("coverage", "complete")
    if coverage not in COVERAGE_VALUES:
        raise AdminInterfaceContractError(
            "invalid_coverage", f"unsupported coverage {coverage!r}"
        )

    for count_key in ("active_admin_count", "active_member_count", "enrolled_device_count"):
        val = raw_status.get(count_key, 0)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise AdminInterfaceContractError(
                "invalid_count", f"management_status.{count_key} must be a non-negative integer"
            )

    unverified_fields = raw_status.get("unverified_fields", [])
    if not isinstance(unverified_fields, list) or not all(
        isinstance(f, str) for f in unverified_fields
    ):
        raise AdminInterfaceContractError(
            "invalid_unverified_fields", "unverified_fields must be a list of strings"
        )

    return {
        "organization_label": safe_org_label,
        "organization_status": organization.get("status"),
        "actor_role": derived_role,
        "collection": COLLECTION,
        "three_collections_isolated": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "compute_dispatched": False,
        "active_admin_count": raw_status["active_admin_count"],
        "active_member_count": raw_status["active_member_count"],
        "enrolled_device_count": raw_status["enrolled_device_count"],
        "source": str(raw_status.get("source", "organization-admin-api")),
        "refreshed_at": format_utc_instant(refreshed_dt),
        "refresh_age_seconds": age_seconds,
        "freshness": freshness,
        "coverage": coverage,
        "count_is_lower_bound": coverage != "complete" or freshness != "fresh",
        "unverified_fields": list(unverified_fields),
        "status_label": (
            f"Active ({freshness}, {coverage} coverage)"
            if freshness != "unknown"
            else "Active (refresh time unknown)"
        ),
    }


def _project_queue_item(
    raw_item: Mapping[str, Any],
    *,
    current_tenant_id: str,
) -> tuple[dict[str, Any] | None, bool]:
    """Validate and redact a single queue diagnostic item.

    Returns ``(projected_item, dropped_cross_tenant)``.
    """
    if not isinstance(raw_item, Mapping):
        raise AdminInterfaceContractError(
            "invalid_queue_item", "queue diagnostic item must be a mapping"
        )
    item_tenant = raw_item.get("tenant_id")
    if not isinstance(item_tenant, str) or item_tenant != current_tenant_id:
        return None, True

    safe, withheld = _strip_forbidden_keys(raw_item)
    queue_kind = safe.get("queue_kind", "observation")
    non_observation_tamper = queue_kind != "observation"

    stage = safe.get("stage")
    if stage not in QUEUE_STAGES:
        raise AdminInterfaceContractError("invalid_stage", f"unknown queue stage {stage!r}")

    status = safe.get("status")
    if status not in QUEUE_ITEM_STATUSES:
        raise AdminInterfaceContractError("invalid_status", f"unknown queue status {status!r}")

    namespace = safe.get("source_namespace", "other")
    if namespace not in SOURCE_NAMESPACES:
        namespace = "other"

    error_class = safe.get("error_class", "other")
    if error_class not in ERROR_CLASSES:
        error_class = "other"

    attempts_used = safe.get("attempts_used", 0)
    if isinstance(attempts_used, bool) or not isinstance(attempts_used, int) or attempts_used < 0:
        raise AdminInterfaceContractError(
            "invalid_attempts", "attempts_used must be a non-negative integer"
        )

    observed_dt = parse_utc_instant(
        safe.get("observed_at"), field_name="queue_item.observed_at", allow_none=True
    )
    ingested_dt = parse_utc_instant(
        safe.get("ingested_at"), field_name="queue_item.ingested_at", allow_none=True
    )
    dead_lettered_dt = parse_utc_instant(
        safe.get("dead_lettered_at"), field_name="queue_item.dead_lettered_at", allow_none=True
    )

    raw_ref_status = safe.get("raw_ref_status", "withheld")
    if raw_ref_status not in RAW_REF_STATUSES:
        raw_ref_status = "unknown"

    unverified = list(safe.get("unverified_fields") or [])
    if observed_dt is None and "observed_at" not in unverified:
        unverified.append("observed_at")

    reason_code = (
        "non_observation_kind_quarantined"
        if non_observation_tamper
        else str(safe.get("reason_code") or "none")
    )
    redacted_summary = scrub_diagnostic_text(
        safe.get("diagnostic_summary", "Observation queue item"),
        max_length=MAX_SUMMARY_LENGTH,
    )
    if non_observation_tamper:
        redacted_summary = "Fail-closed quarantine: non-observation queue item blocked."

    diag_id = scrub_diagnostic_text(str(safe.get("diagnostic_id", "diag_unknown")), max_length=48)
    projected = {
        "diagnostic_id": diag_id,
        "queue_kind": str(queue_kind),
        "quarantined_non_observation": non_observation_tamper,
        "stage": stage,
        "status": status,
        "status_label": (
            f"Quarantined ({status})" if non_observation_tamper else f"{status.replace('_', ' ').title()}"
        ),
        "source_namespace": namespace,
        "attempts_used": attempts_used,
        "error_class": error_class,
        "reason_code": reason_code,
        "redacted_summary": redacted_summary,
        "payload_redacted": True,
        "raw_payload_returned": False,
        "withheld_fields": withheld,
        "observed_at": format_utc_instant(observed_dt),
        "observed_at_status": "known" if observed_dt is not None else "unknown",
        "ingested_at": format_utc_instant(ingested_dt),
        "dead_lettered_at": format_utc_instant(dead_lettered_dt),
        "unverified_fields": sorted(set(unverified)),
        "lineage": {
            "source_id": str(safe.get("source_id", namespace)),
            "collector_version": str(safe.get("collector_version", "unknown")),
            "schema_version": str(safe.get("schema_version", "unknown")),
            "raw_present": bool(safe.get("raw_present", False)),
            "raw_ref_status": raw_ref_status,
        },
    }
    shell_security.assert_no_private_keys(projected, where="projected_queue_item")
    return projected, False


def _sort_key_for_item(item: Mapping[str, Any], sort_field: str) -> tuple[Any, ...]:
    value = item.get(sort_field)
    if value is None:
        return (1, "", item["diagnostic_id"])
    return (0, value, item["diagnostic_id"])


def _build_queue_diagnostics(
    raw_diag: Mapping[str, Any],
    *,
    current_tenant_id: str,
    query: AdminQueryState,
    now_dt: datetime,
) -> dict[str, Any]:
    if not isinstance(raw_diag, Mapping):
        raise AdminInterfaceContractError(
            "invalid_queue_diagnostics", "queue_diagnostics must be a mapping"
        )
    summary_raw = raw_diag.get("summary", {})
    if not isinstance(summary_raw, Mapping):
        raise AdminInterfaceContractError("invalid_queue_summary", "summary must be a mapping")

    safe_summary, summary_withheld = _strip_forbidden_keys(summary_raw)
    refreshed_dt = parse_utc_instant(
        safe_summary.get("refreshed_at"),
        field_name="queue_diagnostics.summary.refreshed_at",
        allow_none=True,
    )
    age_seconds, freshness = _classify_freshness(refreshed_dt, now_dt=now_dt)

    for int_field in (
        "ready_count",
        "leased_count",
        "backoff_count",
        "dead_letter_count",
        "oldest_age_seconds",
        "max_attempts",
        "series_overflow",
    ):
        val = safe_summary.get(int_field, 0)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise AdminInterfaceContractError(
                "invalid_queue_metric", f"queue summary {int_field} must be a non-negative integer"
            )

    raw_items = raw_diag.get("items", [])
    if not isinstance(raw_items, list):
        raise AdminInterfaceContractError("invalid_queue_items", "items must be a list")

    projected_items: list[dict[str, Any]] = []
    cross_tenant_dropped = 0
    quarantined_non_observation = 0
    all_withheld: set[str] = set(summary_withheld)

    for raw_item in raw_items:
        projected, dropped = _project_queue_item(
            raw_item, current_tenant_id=current_tenant_id
        )
        if dropped or projected is None:
            cross_tenant_dropped += 1
            continue
        if projected["quarantined_non_observation"]:
            quarantined_non_observation += 1
        all_withheld.update(projected["withheld_fields"])
        projected_items.append(projected)

    filtered = [
        item
        for item in projected_items
        if (query.stage is None or item["stage"] == query.stage)
        and (query.source_namespace is None or item["source_namespace"] == query.source_namespace)
        and (query.status is None or item["status"] == query.status)
    ]

    reverse = query.order == "desc"
    if query.sort in {"observed_at", "ingested_at"}:
        # Null timestamps remain explicit unknown and sort last in either direction.
        non_null = [item for item in filtered if item[query.sort] is not None]
        nulls = [item for item in filtered if item[query.sort] is None]
        non_null.sort(
            key=lambda item: (item[query.sort], item["diagnostic_id"]),
            reverse=reverse,
        )
        nulls.sort(key=lambda item: item["diagnostic_id"])
        ordered = non_null + nulls
    else:
        ordered = sorted(
            filtered,
            key=lambda item: _sort_key_for_item(item, query.sort),
            reverse=reverse,
        )

    bounded_items = ordered[: query.page_size]
    aggregates = {
        "ready_count": safe_summary.get("ready_count", 0),
        "leased_count": safe_summary.get("leased_count", 0),
        "backoff_count": safe_summary.get("backoff_count", 0),
        "dead_letter_count": safe_summary.get("dead_letter_count", 0),
        "quarantined_non_observation_count": quarantined_non_observation,
        "oldest_age_seconds": safe_summary.get("oldest_age_seconds", 0),
        "max_attempts": safe_summary.get("max_attempts", 5),
        "series_overflow": safe_summary.get("series_overflow", 0),
        "tenant_fairness_active": bool(safe_summary.get("tenant_fairness_active", True)),
        "refreshed_at": format_utc_instant(refreshed_dt),
        "refresh_age_seconds": age_seconds,
        "freshness": freshness,
        "payload_redacted": True,
        "raw_payload_returned": False,
    }
    shell_security.assert_no_private_keys(aggregates, where="queue_aggregates")
    return {
        "aggregates": aggregates,
        "items": bounded_items,
        "total_matching": len(ordered),
        "returned_count": len(bounded_items),
        "cross_tenant_items_dropped": cross_tenant_dropped,
        "withheld_fields_summary": sorted(all_withheld),
        "redacted": True,
        "raw_payload_returned": False,
    }


def _build_reviewed_workflows_view(raw_workflows: Any) -> list[dict[str, Any]]:
    if raw_workflows is None:
        return []
    if not isinstance(raw_workflows, list):
        raise AdminInterfaceContractError(
            "invalid_workflows", "reviewed_workflows must be a list"
        )
    out: list[dict[str, Any]] = []
    for entry in raw_workflows:
        if not isinstance(entry, Mapping):
            raise AdminInterfaceContractError(
                "invalid_workflow_entry", "workflow entry must be a mapping"
            )
        wf_id = entry.get("workflow_id")
        if wf_id not in REVIEWED_WORKFLOWS:
            continue
        if entry.get("destructive", False) is True:
            continue
        spec = REVIEWED_WORKFLOWS[wf_id]
        out.append(
            {
                "workflow_id": wf_id,
                "title": spec["title"],
                "destructive": False,
                "bounded": spec["bounded"],
                "review_status": str(entry.get("review_status", "pending")),
                "reviewer_role": str(entry.get("reviewer_role", "security_reviewer")),
                "ticket_ref": scrub_diagnostic_text(
                    str(entry.get("ticket_ref", "")), max_length=32
                ),
                "requires_confirmation": spec["requires_confirmation"],
                "scope_note": spec["scope_note"],
                "executed": False,
            }
        )
    return out


def _resolve_error(http_status: int, code: str | None) -> dict[str, Any]:
    resolved_code = code or DEFAULT_STATUS_CODE.get(http_status, "UAD_INTERNAL")
    spec = ERROR_CATALOG.get(resolved_code)
    if spec is None:
        raise AdminInterfaceSecurityError(
            "unknown_error_code", f"{resolved_code!r} is not in ERROR_CATALOG"
        )
    if spec.http_status != http_status:
        raise AdminInterfaceSecurityError(
            "ambiguous_error_mapping",
            f"{resolved_code} requires {spec.http_status}, got {http_status}",
        )
    return {
        "code": spec.code,
        "http_status": spec.http_status,
        "message": spec.default_message,
        "retryable": spec.retryable,
    }


def _accessibility_contract(
    *,
    shell_status: str,
    announcement: dict[str, Any],
) -> dict[str, Any]:
    return {
        "landmarks": [dict(lm) for lm in shell_a11y.LANDMARKS],
        "skip_link": dict(shell_a11y.SKIP_LINK),
        "live_regions": [dict(lr) for lr in shell_a11y.LIVE_REGIONS],
        "heading_hierarchy": [
            {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
            {"level": 2, "id": "management-status-heading", "text": "Management status"},
            {"level": 2, "id": "queue-diagnostics-heading", "text": "Redacted queue diagnostics"},
            {"level": 2, "id": "reviewed-workflows-heading", "text": "Reviewed workflows"},
        ],
        "keyboard": list(shell_a11y.KEYBOARD),
        "target_size_px": shell_a11y.TARGET_SIZE_PX,
        "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
        "non_color_only": True,
        "wcag_criteria": list(shell_a11y.WCAG_CRITERIA),
        "shell_status": shell_status,
        "aria_busy": shell_status in {"loading", "slow"},
        "announcement": announcement,
    }


def build_admin_interface_view(
    payload: Mapping[str, Any],
    *,
    path: str = "/admin",
    current_tenant_id: str,
    now: str,
) -> dict[str, Any]:
    """Build the fail-closed, passive, redacted E15-17 admin interface document."""
    route, query = parse_admin_path(path)
    validate_tenant_id(current_tenant_id)
    now_dt = parse_utc_instant(now, field_name="now")
    assert now_dt is not None

    if not isinstance(payload, Mapping):
        raise AdminInterfaceContractError("invalid_payload", "payload must be a mapping")

    access = evaluate_admin_access(
        payload.get("auth_context", {}),
        current_tenant_id=current_tenant_id,
        now=now,
    )

    if not access.allowed:
        a11y = _accessibility_contract(shell_status="denied", announcement=access.aria)
        return {
            "contract_version": CONTRACT_VERSION,
            "route": {
                "name": route.name,
                "template": route.template,
                "plane": route.plane.value,
                "collection": route.collection,
                "query": query.to_query(),
            },
            "access": {
                "status": "denied",
                "http_status": access.http_status,
                "code": access.error_code,
                "reason": access.reason,
                "derived_role": access.derived_role,
                "message": access.safe_message,
                "fetch_executed": False,
            },
            "capabilities": {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "destructive_operations_allowed": False,
                "actions": [],
            },
            "content": {
                "state": "denied",
                "management_status": None,
                "queue_diagnostics": None,
                "reviewed_workflows": None,
                "error": _resolve_error(access.http_status, access.error_code),
            },
            "accessibility": a11y,
        }

    # Only after authorization passes do we inspect the admin payload.
    payload_tenant = payload.get("tenant_id")
    if payload_tenant != current_tenant_id:
        raise AdminInterfaceSecurityError(
            "tenant_scope_mismatch",
            "admin payload tenant_id does not match the active session tenant",
        )

    response_meta = payload.get("response", {"status": "ok", "http_status": 200, "elapsed_ms": 120})
    if not isinstance(response_meta, Mapping):
        raise AdminInterfaceContractError("invalid_response_meta", "response must be a mapping")

    resp_status = response_meta.get("status", "ok")
    if resp_status not in RESPONSE_STATUSES:
        raise AdminInterfaceContractError(
            "invalid_response_status", f"unsupported response status {resp_status!r}"
        )
    elapsed_ms = response_meta.get("elapsed_ms", 120)
    if isinstance(elapsed_ms, bool) or not isinstance(elapsed_ms, int) or elapsed_ms < 0:
        raise AdminInterfaceContractError("invalid_elapsed_ms", "elapsed_ms must be >= 0")

    if resp_status == "loading":
        shell_status = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        ann = shell_a11y.announce(shell_status)
        return {
            "contract_version": CONTRACT_VERSION,
            "route": {
                "name": route.name,
                "template": route.template,
                "plane": route.plane.value,
                "collection": route.collection,
                "query": query.to_query(),
            },
            "access": {
                "status": "authorized",
                "http_status": 200,
                "code": None,
                "reason": access.reason,
                "derived_role": access.derived_role,
                "message": access.safe_message,
                "fetch_executed": True,
            },
            "capabilities": {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "destructive_operations_allowed": False,
                "actions": [],
            },
            "content": {
                "state": shell_status,
                "management_status": None,
                "queue_diagnostics": None,
                "reviewed_workflows": None,
                "error": None,
            },
            "accessibility": _accessibility_contract(shell_status=shell_status, announcement=ann),
        }

    if resp_status == "error":
        http_status = int(response_meta.get("http_status", 503))
        err_doc = _resolve_error(http_status, response_meta.get("error_code"))
        ann = shell_a11y.announce("error", err_doc["code"])
        return {
            "contract_version": CONTRACT_VERSION,
            "route": {
                "name": route.name,
                "template": route.template,
                "plane": route.plane.value,
                "collection": route.collection,
                "query": query.to_query(),
            },
            "access": {
                "status": "authorized",
                "http_status": 200,
                "code": None,
                "reason": access.reason,
                "derived_role": access.derived_role,
                "message": access.safe_message,
                "fetch_executed": True,
            },
            "capabilities": {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "destructive_operations_allowed": False,
                "actions": [],
            },
            "content": {
                "state": "error",
                "management_status": None,
                "queue_diagnostics": None,
                "reviewed_workflows": None,
                "error": err_doc,
            },
            "accessibility": _accessibility_contract(shell_status="error", announcement=ann),
        }

    organization = payload["auth_context"]["organization"]
    assert access.derived_role is not None
    mgmt = _build_management_status(
        payload.get("management_status", {}),
        organization=organization,
        derived_role=access.derived_role,
        now_dt=now_dt,
    )
    diag = _build_queue_diagnostics(
        payload.get("queue_diagnostics", {}),
        current_tenant_id=current_tenant_id,
        query=query,
        now_dt=now_dt,
    )
    workflows = _build_reviewed_workflows_view(payload.get("reviewed_workflows", []))

    if resp_status == "empty" or (
        diag["returned_count"] == 0 and diag["aggregates"]["dead_letter_count"] == 0 and resp_status == "empty"
    ):
        state = "empty"
        shell_status = "empty"
    elif resp_status == "partial" or mgmt["coverage"] == "partial" or mgmt["freshness"] == "stale":
        state = "partial"
        shell_status = "ready"
    else:
        state = "ready"
        shell_status = "ready"

    ann = shell_a11y.announce(shell_status)
    return {
        "contract_version": CONTRACT_VERSION,
        "route": {
            "name": route.name,
            "template": route.template,
            "plane": route.plane.value,
            "collection": route.collection,
            "query": query.to_query(),
        },
        "access": {
            "status": "authorized",
            "http_status": 200,
            "code": None,
            "reason": access.reason,
            "derived_role": access.derived_role,
            "message": access.safe_message,
            "fetch_executed": True,
        },
        "capabilities": {
            "read_only": True,
            "passive_only": True,
            "compute_opt_in_required": True,
            "destructive_operations_allowed": False,
            "actions": [],
        },
        "content": {
            "state": state,
            "management_status": mgmt if query.section in {"all", "management_status"} else None,
            "queue_diagnostics": diag if query.section in {"all", "queue_diagnostics"} else None,
            "reviewed_workflows": workflows if query.section in {"all", "reviewed_workflows"} else None,
            "error": None,
        },
        "accessibility": _accessibility_contract(shell_status=shell_status, announcement=ann),
    }


def evaluate_workflow_action(
    auth_context: Mapping[str, Any],
    *,
    current_tenant_id: str,
    now: str,
    action_id: str,
    workflow_review: Mapping[str, Any] | None = None,
    confirmation: bool = False,
) -> dict[str, Any]:
    """Gate any administrative workflow request; destructive ops are always out of scope."""
    access = evaluate_admin_access(
        auth_context,
        current_tenant_id=current_tenant_id,
        now=now,
    )
    if not access.allowed:
        return {
            "allowed": False,
            "executed": False,
            "http_status": access.http_status,
            "code": access.error_code,
            "reason": access.reason,
            "destructive": False,
            "review_verified": False,
            "message": access.safe_message,
            "audit_event": None,
        }

    if (
        not isinstance(action_id, str)
        or action_id in DESTRUCTIVE_OPERATIONS
        or (isinstance(workflow_review, Mapping) and workflow_review.get("destructive") is True)
    ):
        reason = "destructive_operation_out_of_scope"
        code = DENIAL_ERROR_CODES[reason]
        return {
            "allowed": False,
            "executed": False,
            "http_status": DENIAL_HTTP_STATUS[reason],
            "code": code,
            "reason": reason,
            "destructive": True,
            "review_verified": False,
            "message": ERROR_CATALOG[code].default_message,
            "audit_event": None,
        }

    spec = REVIEWED_WORKFLOWS.get(action_id)
    if spec is None:
        reason = "workflow_not_in_allowlist"
        code = DENIAL_ERROR_CODES[reason]
        return {
            "allowed": False,
            "executed": False,
            "http_status": DENIAL_HTTP_STATUS[reason],
            "code": code,
            "reason": reason,
            "destructive": False,
            "review_verified": False,
            "message": ERROR_CATALOG[code].default_message,
            "audit_event": None,
        }

    if not isinstance(workflow_review, Mapping):
        reason = "workflow_not_reviewed"
        code = DENIAL_ERROR_CODES[reason]
        return {
            "allowed": False,
            "executed": False,
            "http_status": DENIAL_HTTP_STATUS[reason],
            "code": code,
            "reason": reason,
            "destructive": False,
            "review_verified": False,
            "message": ERROR_CATALOG[code].default_message,
            "audit_event": None,
        }

    review_status = workflow_review.get("review_status")
    reviewer_id = workflow_review.get("reviewer_id")
    ticket_ref = workflow_review.get("ticket_ref")
    reviewed_at = workflow_review.get("reviewed_at")
    reviewed_at_valid = False
    if isinstance(reviewed_at, str):
        try:
            parse_utc_instant(reviewed_at, field_name="workflow_review.reviewed_at")
            reviewed_at_valid = True
        except AdminInterfaceContractError:
            reviewed_at_valid = False

    if (
        review_status != "approved"
        or not isinstance(reviewer_id, str)
        or not reviewer_id.strip()
        or not isinstance(ticket_ref, str)
        or not ticket_ref.strip()
        or not reviewed_at_valid
    ):
        reason = "workflow_not_reviewed"
        code = DENIAL_ERROR_CODES[reason]
        return {
            "allowed": False,
            "executed": False,
            "http_status": DENIAL_HTTP_STATUS[reason],
            "code": code,
            "reason": reason,
            "destructive": False,
            "review_verified": False,
            "message": ERROR_CATALOG[code].default_message,
            "audit_event": None,
        }

    if spec["requires_confirmation"] and confirmation is not True:
        reason = "confirmation_required"
        code = DENIAL_ERROR_CODES[reason]
        return {
            "allowed": False,
            "executed": False,
            "http_status": DENIAL_HTTP_STATUS[reason],
            "code": code,
            "reason": reason,
            "destructive": False,
            "review_verified": True,
            "message": ERROR_CATALOG[code].default_message,
            "audit_event": None,
        }

    audit_event = {
        "action_id": action_id,
        "actor_role": access.derived_role,
        "review_status": "approved",
        "ticket_ref": scrub_diagnostic_text(ticket_ref, max_length=32),
        "occurred_at": format_utc_instant(parse_utc_instant(now, field_name="now")),
        "payload_redacted": True,
    }
    shell_security.assert_no_private_keys(audit_event, where="workflow_audit_event")
    return {
        "allowed": True,
        "executed": False,
        "http_status": 200,
        "code": None,
        "reason": "reviewed_workflow_authorized",
        "destructive": False,
        "review_verified": True,
        "message": f"Reviewed workflow {action_id} authorized.",
        "audit_event": audit_event,
    }


def render_route_table() -> str:
    """Render the E15-17 admin route table as Markdown."""
    lines = [
        "| route | plane | collection | required scope | read-only |",
        "|---|---|---|---|---|",
    ]
    for route in ROUTE_SPECS:
        lines.append(
            f"| `{route.template}` | {route.plane.value} | `{route.collection}` | `{route.required_scope}` | {str(route.read_only).lower()} |"
        )
    return "\n".join(lines)


def render_role_matrix_table() -> str:
    """Render the E15-17 org/role/session authorization table as Markdown."""
    rows = [
        ("owner (active org, active session, tenant:admin)", "authorized", "200", "Read-only management status, redacted diagnostics, reviewed workflows"),
        ("admin (active org, active session, tenant:admin)", "authorized", "200", "Read-only management status, redacted diagnostics, reviewed workflows"),
        ("admin without tenant:admin scope", "denied", "403", "UAD_AUTH_FORBIDDEN (missing_admin_scope); zero data fetched"),
        ("member / viewer / operator / auditor / billing / guest", "denied", "403", "UAD_AUTH_FORBIDDEN (nonadmin_role); zero data fetched"),
        ("collector_service principal", "denied", "403", "UAD_AUTH_FORBIDDEN (collector_principal_forbidden); zero data fetched"),
        ("expired or revoked session", "denied", "401", "UAD_AUTH_UNAUTHENTICATED (session_expired / session_revoked); zero data fetched"),
        ("revoked / expired / missing membership", "denied", "403", "UAD_AUTH_FORBIDDEN; zero data fetched"),
        ("cross-tenant or cross-org request", "denied", "403", "UAD_AUTH_TENANT_MISMATCH / organization_mismatch; zero data fetched"),
    ]
    lines = [
        "| permutation | access | HTTP | behavior |",
        "|---|---|---|---|",
    ]
    for perm, acc, status, behavior in rows:
        lines.append(f"| {perm} | {acc} | {status} | {behavior} |")
    return "\n".join(lines)


def render_boundary_table() -> str:
    """Render the E15-17 shell boundary table as Markdown."""
    rows = [
        ("loading", "loading, elapsed_ms=400", "loading", "polite", "True"),
        ("slow", "loading, elapsed_ms=1500", "slow", "polite", "True"),
        ("ready", "authorized, ok", "ready", "polite", "False"),
        ("empty", "authorized, empty", "empty", "polite", "False"),
        ("partial", "authorized, stale/partial coverage", "ready", "polite", "False"),
        ("denied-401", "expired/revoked/missing session", "denied", "assertive", "False"),
        ("denied-403", "non-admin / revoked membership / tenant mismatch", "denied", "assertive", "False"),
        ("error-503", "error, http_status=503", "error", "assertive", "False"),
    ]
    lines = [
        "| state | input | shell_status | politeness | aria_busy |",
        "|---|---|---|---|---|",
    ]
    for state, inp, shell_st, pol, busy in rows:
        lines.append(f"| `{state}` | {inp} | {shell_st} | {pol} | {busy} |")
    return "\n".join(lines)


def render_workflow_policy_table() -> str:
    """Render the E15-17 workflow vs destructive-operations table as Markdown."""
    rows = [
        ("destructive operation (e.g. `delete_tenant`, `purge_user_data`, `trigger_compute_workload`)", "never", "403 UAD_AUTH_FORBIDDEN (`destructive_operation_out_of_scope`)"),
        ("unreviewed or pending workflow", "never", "403 UAD_AUTH_FORBIDDEN (`workflow_not_reviewed`)"),
        ("reviewed non-destructive workflow by non-admin", "never", "403 UAD_AUTH_FORBIDDEN (`nonadmin_role`)"),
        ("reviewed workflow without confirmation", "never", "400 UAD_REQ_INVALID_FORMAT (`confirmation_required`)"),
        ("`reviewed_dead_letter_requeue` (approved, confirmed, admin/owner)", "authorized", "200 (`reviewed_workflow_authorized`, redacted audit)"),
        ("`reviewed_diagnostics_export_request` (approved, confirmed, admin/owner)", "authorized", "200 (`reviewed_workflow_authorized`, redacted audit)"),
    ]
    lines = [
        "| workflow class | allowed | outcome |",
        "|---|---|---|",
    ]
    for wf_cls, allowed, outcome in rows:
        lines.append(f"| {wf_cls} | {allowed} | {outcome} |")
    return "\n".join(lines)


def apply_patch(doc: dict[str, Any], patch_ops: Sequence[Sequence[Any]]) -> dict[str, Any]:
    """Apply simple JSON path patches (with ``__delete__`` sentinel) to a fixture dict."""
    for op in patch_ops:
        if len(op) < 2:
            raise ValueError(f"invalid patch op {op!r}")
        *keys, value = op
        target: Any = doc
        for key in keys[:-1]:
            target = target[key]
        leaf = keys[-1]
        if value == "__delete__":
            if isinstance(target, dict):
                target.pop(leaf, None)
        else:
            target[leaf] = value
    return doc


def load_fixture(path: Path) -> dict[str, Any]:
    """Load and structurally validate the E15-17 synthetic fixture file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("synthetic") is not True:
        raise AdminInterfaceContractError("non_synthetic_fixture", "fixture must set synthetic=true")
    return data
