"""Policy, typed error semantics, scope guards, and redaction for Fleet API integration.

Stdlib only (Python 3.12+). Executes zero network, socket, or process I/O.
Enforces the Phase 2 bounded read-only Fleet API client boundary after the
Phase 1 passive-inventory gate:

- HTTPS only with strict TLS verification and operator-supplied DNS hostname.
- Tenant, organization, and team scope validation on configuration, handshake,
  request queries, and returned inventory records.
- Version-, edition-, OS-, and permission-specific capability matrix pinned to
  Fleet ``fleet-v4.62.0`` (commit ``0105dc68e6d702a911db54f99206d0dfff8f0d3f``)
  and recorded osquery ``5.14.1``; no upstream code is vendored
  (``SELECTED_LICENSE_ROUTE = None``).
- Redirected (3xx) and write/enqueue/install/enrollment endpoints are never used
  and fail closed with typed errors.
- Bounded pagination and retry ceilings with explicit non-retryable vs
  retryable error classifications.
- Strict redaction ensuring tokens, secrets, serials, and raw addresses never
  appear in returned records, errors, health events, or observation envelopes.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

SCHEMA_VERSION = "1.0.0"
FLEET_PIN = "fleet-v4.62.0"
FLEET_VERSION = "4.62.0"
FLEET_COMMIT = "0105dc68e6d702a911db54f99206d0dfff8f0d3f"
FLEET_DOCS_URL = "https://fleetdm.com/docs/api/rest-api"
OSQUERY_PIN = "5.14.1"

UPSTREAM_LICENSE_EXPRESSION = "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary"
SELECTED_LICENSE_ROUTE = None
VENDORS_UPSTREAM_SOURCE = False

FLEET_API_PREFIX = "/api/v1/fleet/"
READ_ONLY_METHOD = "GET"
ALLOWED_READ_ONLY_ROLES = frozenset({"observer", "observer_plus"})
WRITE_ROLES = frozenset({"admin", "maintainer", "gitops"})
ALLOWED_EDITIONS = frozenset({"free", "premium"})
KNOWN_HOST_OSES = frozenset({"linux", "macos", "windows"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

MAX_RETRIES_CEILING = 3
DEFAULT_MAX_RETRIES = 2
DEFAULT_BACKOFF_SECONDS = (1.0, 2.0, 4.0)
DEFAULT_RETRY_AFTER_CAP_SECONDS = 300
DEFAULT_TIMEOUT_SECONDS = 5.0

DEFAULT_PER_PAGE = 50
MAX_PER_PAGE = 500
DEFAULT_MAX_PAGES = 20
MAX_PAGES_CEILING = 100
DEFAULT_MAX_RECORDS = 10000
MAX_RECORDS_CEILING = 50000

# Dispositions aligned with fleet-architecture-assessment and API client semantics.
ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_YET_VERIFIED = "not-yet-verified"
PROHIBITED_WRITE = "prohibited_write"
REJECTED_AUTH = "rejected_auth"
REJECTED_CREDENTIALS_MISSING = "rejected_credentials_missing"
REJECTED_DUPLICATE_CURSOR = "rejected_duplicate_cursor"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_GATE_NOT_MET = "rejected_gate_not_met"
REJECTED_INCOMPATIBLE_FIELD = "rejected_incompatible_field"
REJECTED_INSECURE_TRANSPORT = "rejected_insecure_transport"
REJECTED_INVALID_REQUEST = "rejected_invalid_request"
REJECTED_NON_READONLY_IDENTITY = "rejected_non_readonly_identity"
REJECTED_NOT_APPROVED = "rejected_not_approved"
REJECTED_ORG_SCOPE = "rejected_org_scope"
REJECTED_PERMISSION = "rejected_permission"
REJECTED_REDIRECT = "rejected_redirect"
REJECTED_TLS_ERROR = "rejected_tls_error"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
REJECTED_UNEXPECTED_STATUS = "rejected_unexpected_status"
RETRYABLE_RATE_LIMITED = "retryable_rate_limited"
RETRYABLE_UPSTREAM_ERROR = "retryable_upstream_error"
UNKNOWN_TARGET = "unknown_target"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        NOT_YET_VERIFIED,
        PROHIBITED_WRITE,
        REJECTED_AUTH,
        REJECTED_CREDENTIALS_MISSING,
        REJECTED_DUPLICATE_CURSOR,
        REJECTED_EDITION_GATED,
        REJECTED_GATE_NOT_MET,
        REJECTED_INCOMPATIBLE_FIELD,
        REJECTED_INSECURE_TRANSPORT,
        REJECTED_INVALID_REQUEST,
        REJECTED_NON_READONLY_IDENTITY,
        REJECTED_NOT_APPROVED,
        REJECTED_ORG_SCOPE,
        REJECTED_PERMISSION,
        REJECTED_REDIRECT,
        REJECTED_TLS_ERROR,
        REJECTED_UNEXPECTED_RESULT,
        REJECTED_UNEXPECTED_STATUS,
        RETRYABLE_RATE_LIMITED,
        RETRYABLE_UPSTREAM_ERROR,
        UNKNOWN_TARGET,
    }
)

HTTP_DISPOSITIONS = {
    200: ACCEPTED,
    301: REJECTED_REDIRECT,
    302: REJECTED_REDIRECT,
    303: REJECTED_REDIRECT,
    307: REJECTED_REDIRECT,
    308: REJECTED_REDIRECT,
    400: REJECTED_INVALID_REQUEST,
    401: REJECTED_AUTH,
    402: REJECTED_EDITION_GATED,
    403: REJECTED_PERMISSION,
    404: UNKNOWN_TARGET,
    422: REJECTED_INVALID_REQUEST,
    429: RETRYABLE_RATE_LIMITED,
}

# Sensitive keys and patterns scrubbed from all results, errors, and health events.
SENSITIVE_FIELD_NAMES = frozenset(
    {
        "authorization",
        "bearer",
        "token",
        "api_token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "enroll_secret",
        "enroll_secrets",
        "password",
        "private_key",
        "hardware_serial",
        "board_serial",
        "primary_ip",
        "primary_mac",
        "raw_headers",
    }
)

ALLOWED_HOST_PROJECTION = (
    "host_uuid",
    "platform",
    "platform_like",
    "os_version",
    "osquery_version",
    "build",
    "code_name",
    "status",
    "seen_time",
    "detail_updated_at",
    "team_id",
    "team_name",
)

HOST_FIELD_TYPES: dict[str, tuple[type, ...]] = {
    "host_uuid": (str,),
    "platform": (str,),
    "platform_like": (str,),
    "os_version": (str,),
    "osquery_version": (str,),
    "build": (str,),
    "code_name": (str,),
    "status": (str,),
    "seen_time": (str,),
    "detail_updated_at": (str,),
    "team_id": (int,),
    "team_name": (str,),
}

SOFTWARE_VERSION_FIELD_TYPES: dict[str, tuple[type, ...]] = {
    "name": (str,),
    "version": (str,),
    "source": (str,),
    "generated_cpe": (str,),
    "bundle_identifier": (str,),
    "hosts_count": (int,),
}

SOFTWARE_TITLE_FIELD_TYPES: dict[str, tuple[type, ...]] = {
    "name": (str,),
    "source": (str,),
    "browser": (str,),
    "versions_count": (int,),
}

ALLOWED_OSQUERY_RECORDED_COLUMNS = {
    "system_info": frozenset(
        {
            "hostname",
            "uuid",
            "cpu_type",
            "cpu_brand",
            "cpu_physical_cores",
            "cpu_logical_cores",
            "physical_memory",
            "hardware_vendor",
            "hardware_model",
        }
    ),
    "cpu_info": frozenset(
        {"device_id", "model", "manufacturer", "number_of_cores", "logical_processors"}
    ),
    "deb_packages": frozenset({"name", "version", "arch", "revision", "source", "status"}),
    "rpm_packages": frozenset({"name", "version", "release", "arch", "epoch", "vendor"}),
    "apps": frozenset(
        {"name", "bundle_identifier", "bundle_short_version", "bundle_version", "path"}
    ),
    "programs": frozenset({"name", "version", "publisher", "install_date", "install_location"}),
}

RESTRICTED_OSQUERY_COLUMNS = frozenset(
    {"hardware_serial", "board_serial", "environment", "identifying_number", "uninstall_string"}
)

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)(?!\[REDACTED\])[A-Za-z0-9._\-+/=]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization|enroll[_-]?secret)"
    r"(\s*[:=]\s*)(?:Bearer\s+)?([^\s,;\"'}]+)"
)
_HEX_SERIAL_RE = re.compile(r"\b[0-9a-fA-F]{32,64}\b")


class FleetApiError(Exception):
    """Base typed exception for bounded Fleet API client failures."""

    disposition: str = REJECTED_UNEXPECTED_RESULT
    retryable: bool = False

    def __init__(
        self,
        detail: str,
        *,
        disposition: str | None = None,
        status_code: int | None = None,
        operation: str | None = None,
        retryable: bool | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        if disposition is not None:
            self.disposition = disposition
        if retryable is not None:
            self.retryable = retryable
        self.status_code = status_code
        self.operation = operation


class PrewireBoundaryError(FleetApiError):
    """Raised when a pre-wire gate, config, credential, or method boundary fails."""


class AuthError(FleetApiError):
    """Raised on HTTP 401 unauthorized responses (non-retryable)."""

    disposition = REJECTED_AUTH
    retryable = False


class ForbiddenError(FleetApiError):
    """Raised on HTTP 403 permission denials (non-retryable)."""

    disposition = REJECTED_PERMISSION
    retryable = False


class EditionGatedError(FleetApiError):
    """Raised when an operation or parameter requires Fleet Premium (402)."""

    disposition = REJECTED_EDITION_GATED
    retryable = False


class ScopeMismatchError(FleetApiError):
    """Raised when tenant, organization, or team scope does not match."""

    disposition = REJECTED_ORG_SCOPE
    retryable = False


class RedirectProhibitedError(FleetApiError):
    """Raised when upstream returns a 3xx redirect (redirects are never followed)."""

    disposition = REJECTED_REDIRECT
    retryable = False


class CursorLoopError(FleetApiError):
    """Raised when pagination encounters a duplicate or non-advancing cursor."""

    disposition = REJECTED_DUPLICATE_CURSOR
    retryable = False


class UpstreamCompatibilityError(FleetApiError):
    """Raised when upstream returns an incompatible field type or drifted contract."""

    disposition = REJECTED_INCOMPATIBLE_FIELD
    retryable = False


class RateLimitError(FleetApiError):
    """Raised on HTTP 429 rate-limit exhaustion or excessive Retry-After."""

    disposition = RETRYABLE_RATE_LIMITED
    retryable = True


class UpstreamTransientError(FleetApiError):
    """Raised on HTTP 5xx or timeout exhaustion after bounded retries."""

    disposition = RETRYABLE_UPSTREAM_ERROR
    retryable = True


class TlsVerificationError(FleetApiError):
    """Raised immediately on TLS certificate or verification fault (never retried)."""

    disposition = REJECTED_TLS_ERROR
    retryable = False


_DISPOSITION_ERROR_MAP: dict[str, type[FleetApiError]] = {
    REJECTED_GATE_NOT_MET: PrewireBoundaryError,
    REJECTED_NOT_APPROVED: PrewireBoundaryError,
    REJECTED_INSECURE_TRANSPORT: PrewireBoundaryError,
    REJECTED_CREDENTIALS_MISSING: PrewireBoundaryError,
    PROHIBITED_WRITE: PrewireBoundaryError,
    REJECTED_INVALID_REQUEST: PrewireBoundaryError,
    REJECTED_NON_READONLY_IDENTITY: PrewireBoundaryError,
    NOT_YET_VERIFIED: PrewireBoundaryError,
    REJECTED_AUTH: AuthError,
    REJECTED_PERMISSION: ForbiddenError,
    REJECTED_EDITION_GATED: EditionGatedError,
    REJECTED_ORG_SCOPE: ScopeMismatchError,
    REJECTED_REDIRECT: RedirectProhibitedError,
    REJECTED_DUPLICATE_CURSOR: CursorLoopError,
    REJECTED_INCOMPATIBLE_FIELD: UpstreamCompatibilityError,
    RETRYABLE_RATE_LIMITED: RateLimitError,
    RETRYABLE_UPSTREAM_ERROR: UpstreamTransientError,
    REJECTED_TLS_ERROR: TlsVerificationError,
}


def build_typed_error(
    disposition: str,
    detail: str,
    *,
    status_code: int | None = None,
    operation: str | None = None,
    extra_secrets: Sequence[str] = (),
) -> FleetApiError:
    """Construct a typed FleetApiError with redacted detail text."""
    scrubbed, _ = redact_text(detail, extra_secrets)
    cls = _DISPOSITION_ERROR_MAP.get(disposition, FleetApiError)
    return cls(
        scrubbed,
        disposition=disposition,
        status_code=status_code,
        operation=operation,
    )


def describe_typed_error(err: FleetApiError) -> dict[str, Any]:
    """Serialize a typed FleetApiError to a deterministic, redacted mapping."""
    return {
        "error_type": type(err).__name__,
        "disposition": err.disposition,
        "retryable": err.retryable,
        "status_code": err.status_code,
        "operation": err.operation,
        "detail": err.detail,
    }


@dataclass(frozen=True)
class OperationSpec:
    """Version-, edition-, OS-, and permission-pinned Fleet REST operation."""

    id: str
    method: str
    path_template: str
    editions: frozenset[str]
    host_oses: frozenset[str]
    permission: str
    pagination_mode: str = "none"  # "none", "page", "cursor_or_page"
    gates: tuple[str, ...] = ()
    phase: str = "inventory"  # "handshake" or "inventory"


APPROVED_OPERATIONS: tuple[OperationSpec, ...] = (
    OperationSpec(
        id="fleet-version",
        method="GET",
        path_template="/api/v1/fleet/version",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        phase="handshake",
    ),
    OperationSpec(
        id="fleet-me",
        method="GET",
        path_template="/api/v1/fleet/me",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        phase="handshake",
    ),
    OperationSpec(
        id="fleet-hosts-list",
        method="GET",
        path_template="/api/v1/fleet/hosts",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        pagination_mode="cursor_or_page",
    ),
    OperationSpec(
        id="fleet-hosts-count",
        method="GET",
        path_template="/api/v1/fleet/hosts/count",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
    ),
    OperationSpec(
        id="fleet-host-detail",
        method="GET",
        path_template="/api/v1/fleet/hosts/{id}",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
    ),
    OperationSpec(
        id="fleet-host-mdm",
        method="GET",
        path_template="/api/v1/fleet/hosts/{id}/mdm",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"macos", "windows"}),
        permission="observer",
        gates=("os:macos", "os:windows", "mdm-required"),
    ),
    OperationSpec(
        id="fleet-software-titles",
        method="GET",
        path_template="/api/v1/fleet/software/titles",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        pagination_mode="cursor_or_page",
        gates=("experimental",),
    ),
    OperationSpec(
        id="fleet-software-versions",
        method="GET",
        path_template="/api/v1/fleet/software/versions",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        pagination_mode="cursor_or_page",
    ),
    OperationSpec(
        id="fleet-labels-list",
        method="GET",
        path_template="/api/v1/fleet/labels",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        pagination_mode="page",
    ),
    OperationSpec(
        id="fleet-labels-hosts",
        method="GET",
        path_template="/api/v1/fleet/labels/{id}/hosts",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        pagination_mode="cursor_or_page",
    ),
    OperationSpec(
        id="fleet-teams-list",
        method="GET",
        path_template="/api/v1/fleet/teams",
        editions=frozenset({"premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        pagination_mode="page",
        gates=("edition:premium",),
    ),
)

_APPROVED_BY_TEMPLATE = {op.path_template: op for op in APPROVED_OPERATIONS}

PROHIBITED_PATH_FRAGMENTS = (
    "/enroll_secret",
    "/enroll_secrets",
    "/enrollment_profiles",
    "/scripts/run",
    "/queries/run",
    "/software/install",
    "/setup",
    "/users",
    "/invites",
)
PROHIBITED_PATH_REGEXES = (
    re.compile(r"^/api/v1/fleet/queries/[^/]+/run$"),
    re.compile(r"^/api/v1/fleet/hosts/[^/]+/(?:lock|unlock|wipe|refetch|transfer|mdm/commands)$"),
    re.compile(r"^/api/v1/fleet/software/(?:titles|packages|install)(?:/.*)?$"),
)

_APPROVED_PATH_MATCHERS: tuple[tuple[re.Pattern[str], OperationSpec], ...] = (
    (re.compile(r"^/api/v1/fleet/version$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/version"]),
    (re.compile(r"^/api/v1/fleet/me$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/me"]),
    (re.compile(r"^/api/v1/fleet/hosts$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/hosts"]),
    (re.compile(r"^/api/v1/fleet/hosts/count$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/hosts/count"]),
    (re.compile(r"^/api/v1/fleet/hosts/[0-9]+$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/hosts/{id}"]),
    (re.compile(r"^/api/v1/fleet/hosts/[0-9]+/mdm$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/hosts/{id}/mdm"]),
    (re.compile(r"^/api/v1/fleet/software/titles$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/software/titles"]),
    (re.compile(r"^/api/v1/fleet/software/versions$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/software/versions"]),
    (re.compile(r"^/api/v1/fleet/labels$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/labels"]),
    (re.compile(r"^/api/v1/fleet/labels/[0-9]+/hosts$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/labels/{id}/hosts"]),
    (re.compile(r"^/api/v1/fleet/teams$"), _APPROVED_BY_TEMPLATE["/api/v1/fleet/teams"]),
)


@dataclass(frozen=True)
class OperatorConfig:
    """Operator-supplied, tenant-approved Fleet API client configuration."""

    tenant_id: str
    org_id: str
    base_url: str
    tenant_approved: bool = True
    passive_inventory_gate_passed: bool = True
    operator_dns_resolved: bool = True
    tls_verify: bool = True
    expected_edition: str | None = None
    allowed_team_ids: tuple[int, ...] = ()
    team_scope_required: bool = False
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_after_cap_seconds: int = DEFAULT_RETRY_AFTER_CAP_SECONDS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    per_page: int = DEFAULT_PER_PAGE
    max_pages: int = DEFAULT_MAX_PAGES
    max_records: int = DEFAULT_MAX_RECORDS


@dataclass(frozen=True)
class BoundaryDecision:
    """Result of a pre-wire configuration, credential, request, or scope check."""

    allowed: bool
    disposition: str
    detail: str
    operation: OperationSpec | None = None


@dataclass(frozen=True)
class HandshakeResult:
    """Outcome of the synthetic Fleet server handshake and capability discovery."""

    disposition: str
    server_version: str | None
    edition: str | None
    org_id: str | None
    roles: tuple[str, ...]
    allowed_team_ids: tuple[int, ...] | None
    capabilities: dict[str, Any]
    detail: str


def _is_valid_operator_dns_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    lowered = host.rstrip(".").lower()
    if lowered in {"localhost", "localhost.localdomain"}:
        return False
    try:
        ipaddress.ip_address(lowered)
        return False
    except ValueError:
        pass
    labels = lowered.split(".")
    if len(labels) < 2:
        return False
    return all(_DNS_LABEL_RE.fullmatch(label) is not None for label in labels)


def validate_operator_config(config: OperatorConfig) -> BoundaryDecision:
    """Validate Phase 1 gate, tenant/team scope, HTTPS/TLS/DNS, and pagination bounds."""
    if not config.passive_inventory_gate_passed:
        return BoundaryDecision(
            False,
            REJECTED_GATE_NOT_MET,
            "Phase 1 passive inventory gate has not passed",
        )
    if not config.tenant_approved:
        return BoundaryDecision(
            False,
            REJECTED_NOT_APPROVED,
            "Fleet API client is not approved for this tenant",
        )
    if not isinstance(config.tenant_id, str) or not config.tenant_id.strip():
        return BoundaryDecision(
            False,
            REJECTED_ORG_SCOPE,
            "tenant_id must be a non-empty string",
        )
    if not isinstance(config.org_id, str) or not config.org_id.strip():
        return BoundaryDecision(
            False,
            REJECTED_ORG_SCOPE,
            "org_id must be a non-empty string",
        )
    if config.team_scope_required and not config.allowed_team_ids:
        return BoundaryDecision(
            False,
            REJECTED_ORG_SCOPE,
            "team_scope_required is true but allowed_team_ids is empty",
        )
    for team_id in config.allowed_team_ids:
        if isinstance(team_id, bool) or not isinstance(team_id, int) or team_id < 0:
            return BoundaryDecision(
                False,
                REJECTED_ORG_SCOPE,
                "allowed_team_ids must contain non-negative integers",
            )
    if not config.tls_verify:
        return BoundaryDecision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            "TLS certificate verification cannot be disabled",
        )
    if not config.operator_dns_resolved:
        return BoundaryDecision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            "operator-supplied DNS resolution is not verified",
        )
    parsed = urlparse(config.base_url or "")
    if parsed.scheme.lower() != "https":
        return BoundaryDecision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            f"HTTPS is required; got scheme {parsed.scheme!r}",
        )
    if parsed.username or parsed.password:
        return BoundaryDecision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            "embedded URL userinfo credentials are prohibited",
        )
    if parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        return BoundaryDecision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            "base_url must identify the Fleet server origin only",
        )
    host = parsed.hostname or ""
    if not _is_valid_operator_dns_host(host):
        return BoundaryDecision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            f"base_url host {host!r} must be an operator-supplied DNS name (no IP/localhost)",
        )
    if (
        isinstance(config.max_retries, bool)
        or not isinstance(config.max_retries, int)
        or not 0 <= config.max_retries <= MAX_RETRIES_CEILING
    ):
        return BoundaryDecision(
            False,
            REJECTED_INVALID_REQUEST,
            f"max_retries must be in 0..{MAX_RETRIES_CEILING}",
        )
    if (
        isinstance(config.retry_after_cap_seconds, bool)
        or not isinstance(config.retry_after_cap_seconds, int)
        or not 1 <= config.retry_after_cap_seconds <= DEFAULT_RETRY_AFTER_CAP_SECONDS
    ):
        return BoundaryDecision(
            False,
            REJECTED_INVALID_REQUEST,
            f"retry_after_cap_seconds must be in 1..{DEFAULT_RETRY_AFTER_CAP_SECONDS}",
        )
    if (
        isinstance(config.per_page, bool)
        or not isinstance(config.per_page, int)
        or not 1 <= config.per_page <= MAX_PER_PAGE
    ):
        return BoundaryDecision(
            False,
            REJECTED_INVALID_REQUEST,
            f"per_page must be in 1..{MAX_PER_PAGE}",
        )
    if (
        isinstance(config.max_pages, bool)
        or not isinstance(config.max_pages, int)
        or not 1 <= config.max_pages <= MAX_PAGES_CEILING
    ):
        return BoundaryDecision(
            False,
            REJECTED_INVALID_REQUEST,
            f"max_pages must be in 1..{MAX_PAGES_CEILING}",
        )
    if (
        isinstance(config.max_records, bool)
        or not isinstance(config.max_records, int)
        or not 1 <= config.max_records <= MAX_RECORDS_CEILING
    ):
        return BoundaryDecision(
            False,
            REJECTED_INVALID_REQUEST,
            f"max_records must be in 1..{MAX_RECORDS_CEILING}",
        )
    if config.expected_edition is not None and config.expected_edition not in ALLOWED_EDITIONS:
        return BoundaryDecision(
            False,
            REJECTED_INVALID_REQUEST,
            f"expected_edition must be one of {sorted(ALLOWED_EDITIONS)} or None",
        )
    return BoundaryDecision(True, ACCEPTED, f"https://{host}")


def validate_credentials(token: str | None) -> BoundaryDecision:
    """Fail closed when bearer credentials are missing, blank, or malformed."""
    if not isinstance(token, str) or not token.strip():
        return BoundaryDecision(
            False,
            REJECTED_CREDENTIALS_MISSING,
            "read-only Fleet API bearer token is missing",
        )
    if any(ch.isspace() for ch in token.strip()):
        return BoundaryDecision(
            False,
            REJECTED_CREDENTIALS_MISSING,
            "bearer token must not contain whitespace",
        )
    return BoundaryDecision(True, ACCEPTED, "credentials present")


def evaluate_request(
    method: str,
    path: str,
    query: Mapping[str, Any] | None = None,
    *,
    host_os: str | None = None,
) -> BoundaryDecision:
    """Enforce read-only Observer boundary, OS gates, and pagination parameters."""
    if not isinstance(method, str) or not isinstance(path, str):
        return BoundaryDecision(False, REJECTED_INVALID_REQUEST, "method and path must be strings")
    upper_method = method.strip().upper()
    path_only = path.split("?", 1)[0]
    if "://" in path_only or any(ch.isspace() for ch in path):
        return BoundaryDecision(False, REJECTED_INVALID_REQUEST, "malformed Fleet request path")
    if any(seg in {".", "..", ""} for seg in path_only.lstrip("/").split("/")):
        return BoundaryDecision(False, REJECTED_INVALID_REQUEST, "invalid path segments")

    if upper_method != READ_ONLY_METHOD:
        return BoundaryDecision(
            False,
            PROHIBITED_WRITE,
            f"{upper_method} {path_only} is prohibited: write, enqueue, install, and enroll operations are blocked",
        )
    if not path_only.startswith(FLEET_API_PREFIX):
        return BoundaryDecision(
            False,
            REJECTED_NOT_APPROVED,
            f"path {path_only!r} is outside {FLEET_API_PREFIX}",
        )
    if any(frag in path_only for frag in PROHIBITED_PATH_FRAGMENTS):
        return BoundaryDecision(
            False,
            PROHIBITED_WRITE,
            f"GET {path_only} accesses prohibited enrollment/execution surface",
        )
    if query and "query" in query:
        return BoundaryDecision(
            False,
            REJECTED_NOT_APPROVED,
            "Fleet host search query parameter is disabled to prevent serial/address search",
        )

    for pattern, op in _APPROVED_PATH_MATCHERS:
        if pattern.fullmatch(path_only):
            if host_os is not None and "any" not in op.host_oses:
                normalized_os = host_os.strip().lower()
                if normalized_os not in KNOWN_HOST_OSES:
                    return BoundaryDecision(
                        False,
                        NOT_YET_VERIFIED,
                        f"operation {op.id} host OS {host_os!r} is not verified",
                        operation=op,
                    )
                if normalized_os not in op.host_oses:
                    return BoundaryDecision(
                        False,
                        REJECTED_NOT_APPROVED,
                        f"operation {op.id} is gated to {sorted(op.host_oses)}, not {normalized_os!r}",
                        operation=op,
                    )
            if query:
                for p_key in ("page", "per_page"):
                    if p_key in query:
                        val = query[p_key]
                        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                            return BoundaryDecision(
                                False,
                                REJECTED_INVALID_REQUEST,
                                f"{p_key} query parameter must be a non-negative integer",
                            )
                        if p_key == "per_page" and not 1 <= val <= MAX_PER_PAGE:
                            return BoundaryDecision(
                                False,
                                REJECTED_INVALID_REQUEST,
                                f"per_page must be in 1..{MAX_PER_PAGE}",
                            )
            return BoundaryDecision(True, ACCEPTED, f"approved read {op.id}", operation=op)

    for pattern in PROHIBITED_PATH_REGEXES:
        if pattern.fullmatch(path_only):
            return BoundaryDecision(
                False,
                PROHIBITED_WRITE,
                f"GET {path_only} is outside passive inventory scope",
            )

    return BoundaryDecision(
        False,
        REJECTED_NOT_APPROVED,
        f"GET {path_only} is not in the approved Fleet read-only allowlist",
    )


def classify_http_status(status: int) -> str:
    """Map an HTTP status code to a fail-closed disposition."""
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        return REJECTED_UNEXPECTED_STATUS
    if 500 <= status <= 599:
        return RETRYABLE_UPSTREAM_ERROR
    return HTTP_DISPOSITIONS.get(status, REJECTED_UNEXPECTED_STATUS)


def resolve_effective_team_scope(
    operator_teams: Sequence[int],
    token_teams: tuple[int, ...] | None,
) -> tuple[tuple[int, ...] | None, str | None]:
    """Compute effective team IDs from operator config and token scope, or return error."""
    op_set = set(operator_teams)
    if token_teams is None:
        return (tuple(sorted(op_set)) if op_set else None), None
    token_set = set(token_teams)
    if not op_set:
        return tuple(sorted(token_set)), None
    if not op_set <= token_set:
        missing = sorted(op_set - token_set)
        return None, (
            f"operator allowed_team_ids {sorted(op_set)} exceeds token team scope {sorted(token_set)} "
            f"(missing {missing})"
        )
    return tuple(sorted(op_set)), None


def evaluate_handshake(
    config: OperatorConfig,
    version_body: Any,
    me_body: Any,
    teams_probe_status: int | None = None,
) -> HandshakeResult:
    """Verify pinned Fleet version, read-only identity, tenant/org/team scope, and edition."""
    if not isinstance(version_body, Mapping):
        return HandshakeResult(
            disposition=REJECTED_UNEXPECTED_RESULT,
            server_version=None,
            edition=None,
            org_id=None,
            roles=(),
            allowed_team_ids=None,
            capabilities={},
            detail="GET /api/v1/fleet/version returned non-object payload",
        )
    version = version_body.get("version")
    if not isinstance(version, str) or not version.strip():
        return HandshakeResult(
            disposition=REJECTED_UNEXPECTED_RESULT,
            server_version=None,
            edition=None,
            org_id=None,
            roles=(),
            allowed_team_ids=None,
            capabilities={},
            detail="Fleet version field is missing",
        )
    if version != FLEET_VERSION:
        return HandshakeResult(
            disposition=NOT_YET_VERIFIED,
            server_version=version,
            edition=None,
            org_id=None,
            roles=(),
            allowed_team_ids=None,
            capabilities={},
            detail=f"server version {version!r} does not match pinned {FLEET_VERSION!r}",
        )

    if not isinstance(me_body, Mapping) or not isinstance(me_body.get("user"), Mapping):
        return HandshakeResult(
            disposition=REJECTED_UNEXPECTED_RESULT,
            server_version=version,
            edition=None,
            org_id=None,
            roles=(),
            allowed_team_ids=None,
            capabilities={},
            detail="GET /api/v1/fleet/me payload missing user object",
        )
    user = me_body["user"]
    reported_tenant = me_body.get("tenant_id")
    if reported_tenant is not None and (
        not isinstance(reported_tenant, str) or reported_tenant != config.tenant_id
    ):
        return HandshakeResult(
            disposition=REJECTED_ORG_SCOPE,
            server_version=version,
            edition=None,
            org_id=None,
            roles=(),
            allowed_team_ids=None,
            capabilities={},
            detail=(
                f"tenant scope mismatch: expected {config.tenant_id!r}, "
                f"got {reported_tenant!r}"
            ),
        )

    reported_org = me_body.get("org_id") or user.get("org_id")
    if not isinstance(reported_org, str) or reported_org != config.org_id:
        return HandshakeResult(
            disposition=REJECTED_ORG_SCOPE,
            server_version=version,
            edition=None,
            org_id=reported_org if isinstance(reported_org, str) else None,
            roles=(),
            allowed_team_ids=None,
            capabilities={},
            detail=(
                f"organization scope mismatch: expected {config.org_id!r}, "
                f"got {reported_org!r}"
            ),
        )

    if user.get("api_only") is not True:
        return HandshakeResult(
            disposition=REJECTED_NON_READONLY_IDENTITY,
            server_version=version,
            edition=None,
            org_id=reported_org,
            roles=(),
            allowed_team_ids=None,
            capabilities={},
            detail="Fleet identity must have api_only=true",
        )

    roles: list[str] = []
    global_role = user.get("global_role")
    teams_raw = user.get("teams")
    token_team_ids: tuple[int, ...] | None = None
    if global_role is not None:
        if not isinstance(global_role, str) or global_role not in ALLOWED_READ_ONLY_ROLES:
            return HandshakeResult(
                disposition=REJECTED_NON_READONLY_IDENTITY,
                server_version=version,
                edition=None,
                org_id=reported_org,
                roles=(str(global_role),),
                allowed_team_ids=None,
                capabilities={},
                detail=f"global_role {global_role!r} is not read-only",
            )
        roles.append(f"global:{global_role}")
        token_team_ids = None
    else:
        if not isinstance(teams_raw, list) or not teams_raw:
            return HandshakeResult(
                disposition=REJECTED_NON_READONLY_IDENTITY,
                server_version=version,
                edition=None,
                org_id=reported_org,
                roles=(),
                allowed_team_ids=None,
                capabilities={},
                detail="token has neither global_role nor read-only team roles",
            )
        team_ids: list[int] = []
        for entry in teams_raw:
            if not isinstance(entry, Mapping):
                return HandshakeResult(
                    disposition=REJECTED_UNEXPECTED_RESULT,
                    server_version=version,
                    edition=None,
                    org_id=reported_org,
                    roles=tuple(roles),
                    allowed_team_ids=None,
                    capabilities={},
                    detail="malformed team role entry in /me",
                )
            t_role = entry.get("role")
            t_id = entry.get("id")
            if t_role not in ALLOWED_READ_ONLY_ROLES or not isinstance(t_id, int) or isinstance(t_id, bool):
                return HandshakeResult(
                    disposition=REJECTED_NON_READONLY_IDENTITY,
                    server_version=version,
                    edition=None,
                    org_id=reported_org,
                    roles=tuple(roles),
                    allowed_team_ids=None,
                    capabilities={},
                    detail=f"team role {t_role!r} is not read-only",
                )
            roles.append(f"team:{t_id}:{t_role}")
            team_ids.append(t_id)
        token_team_ids = tuple(sorted(set(team_ids)))

    effective_teams, scope_err = resolve_effective_team_scope(
        config.allowed_team_ids, token_team_ids
    )
    if scope_err is not None:
        return HandshakeResult(
            disposition=REJECTED_ORG_SCOPE,
            server_version=version,
            edition=None,
            org_id=reported_org,
            roles=tuple(roles),
            allowed_team_ids=token_team_ids,
            capabilities={},
            detail=scope_err,
        )

    edition: str | None = None
    if teams_probe_status == 200:
        edition = "premium"
    elif teams_probe_status == 402:
        edition = "free"
    elif isinstance(version_body.get("edition"), str) and version_body["edition"] in ALLOWED_EDITIONS:
        edition = version_body["edition"]
    elif config.expected_edition in ALLOWED_EDITIONS:
        edition = config.expected_edition

    if config.expected_edition is not None and edition is not None and edition != config.expected_edition:
        return HandshakeResult(
            disposition=REJECTED_ORG_SCOPE,
            server_version=version,
            edition=edition,
            org_id=reported_org,
            roles=tuple(roles),
            allowed_team_ids=effective_teams,
            capabilities={},
            detail=f"edition mismatch: expected {config.expected_edition!r}, discovered {edition!r}",
        )

    capabilities = discover_capabilities(version, edition, tuple(roles))
    return HandshakeResult(
        disposition=ACCEPTED,
        server_version=version,
        edition=edition or "unknown",
        org_id=reported_org,
        roles=tuple(roles),
        allowed_team_ids=effective_teams,
        capabilities=capabilities,
        detail="synthetic handshake verified pinned version, read-only identity, and tenant/org/team scope",
    )


def discover_capabilities(
    server_version: str,
    edition: str | None,
    roles: tuple[str, ...],
) -> dict[str, Any]:
    """Return version-, edition-, OS-, and permission-specific capability support map."""
    effective_edition = edition if edition in ALLOWED_EDITIONS else "unknown"
    operations: dict[str, dict[str, Any]] = {}
    for op in APPROVED_OPERATIONS:
        if op.phase == "handshake":
            continue
        if server_version != FLEET_VERSION:
            status = NOT_YET_VERIFIED
        elif effective_edition == "unknown" and op.editions != frozenset({"free", "premium"}):
            status = NOT_YET_VERIFIED
        elif effective_edition != "unknown" and effective_edition not in op.editions:
            status = REJECTED_EDITION_GATED
        else:
            status = "supported-with-gates" if op.gates else "supported"
        operations[op.id] = {
            "method": op.method,
            "path": op.path_template,
            "status": status,
            "editions": sorted(op.editions),
            "host_oses": sorted(op.host_oses),
            "permission": op.permission,
            "pagination_mode": op.pagination_mode,
            "gates": list(op.gates),
        }
    return {
        "pinned_version": FLEET_PIN,
        "server_version": server_version,
        "edition": effective_edition,
        "roles": list(roles),
        "read_only": True,
        "write_operations_allowed": False,
        "redirects_followed": False,
        "operations": operations,
    }


def redact_text(text: Any, extra_secrets: Sequence[str] = ()) -> tuple[str, tuple[str, ...]]:
    """Scrub bearer tokens, secret assignments, long hex serials, and explicit secrets."""
    raw = " ".join(str(text).split())
    redacted_markers: list[str] = []
    out = raw

    for secret in extra_secrets:
        if isinstance(secret, str) and len(secret) >= 4 and secret in out:
            out = out.replace(secret, "[REDACTED]")
            redacted_markers.append("explicit_secret")

    if _BEARER_RE.search(out):
        out = _BEARER_RE.sub(r"\1[REDACTED]", out)
        redacted_markers.append("bearer_token")

    def _kv_repl(match: re.Match[str]) -> str:
        redacted_markers.append(match.group(1).lower())
        return f"{match.group(1)}{match.group(2)}[REDACTED]"

    out = _KV_SECRET_RE.sub(_kv_repl, out)

    if _HEX_SERIAL_RE.search(out):
        out = _HEX_SERIAL_RE.sub("[REDACTED]", out)
        redacted_markers.append("hex_identifier")

    return out[:500], tuple(sorted(set(redacted_markers)))


def redact_mapping(
    mapping: Mapping[str, Any], extra_secrets: Sequence[str] = ()
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Return a copy of a mapping with sensitive keys and values redacted."""
    clean: dict[str, Any] = {}
    redacted_keys: list[str] = []
    for key, value in mapping.items():
        lower_key = str(key).lower()
        if lower_key in SENSITIVE_FIELD_NAMES:
            clean[str(key)] = "[REDACTED]"
            redacted_keys.append(str(key))
        elif isinstance(value, Mapping):
            nested, nested_keys = redact_mapping(value, extra_secrets)
            clean[str(key)] = nested
            redacted_keys.extend(nested_keys)
        elif isinstance(value, list):
            clean_list: list[Any] = []
            for item in value:
                if isinstance(item, Mapping):
                    nested, nested_keys = redact_mapping(item, extra_secrets)
                    clean_list.append(nested)
                    redacted_keys.extend(nested_keys)
                elif isinstance(item, str):
                    text, markers = redact_text(item, extra_secrets)
                    clean_list.append(text)
                    if markers:
                        redacted_keys.append(str(key))
                else:
                    clean_list.append(item)
            clean[str(key)] = clean_list
        elif isinstance(value, str):
            text, markers = redact_text(value, extra_secrets)
            clean[str(key)] = text
            if markers:
                redacted_keys.append(str(key))
        else:
            clean[str(key)] = value
    return clean, tuple(sorted(set(redacted_keys)))


def build_health_event(
    *,
    case_id: str,
    config: OperatorConfig,
    phase: str,
    operation: str,
    disposition: str,
    attempts: int,
    retry_waits_seconds: Sequence[float],
    detail: str,
    edition: str | None = None,
    capabilities_discovered: int = 0,
    error_type: str | None = None,
    extra_secrets: Sequence[str] = (),
    extra_redacted_fields: Sequence[str] = (),
    timestamp: str = "2026-01-01T00:00:00Z",
) -> dict[str, Any]:
    """Build a redacted, JSON-serializable connector health event."""
    parsed = urlparse(config.base_url or "")
    endpoint_host = parsed.hostname or "unconfigured"
    sanitized_detail, detail_markers = redact_text(detail, extra_secrets)
    redacted_fields = sorted(set(detail_markers) | set(extra_redacted_fields))

    if disposition in {ACCEPTED, ACCEPTED_EMPTY}:
        status = "healthy"
    elif disposition == ACCEPTED_PARTIAL:
        status = "degraded"
    elif disposition in {
        PROHIBITED_WRITE,
        REJECTED_AUTH,
        REJECTED_CREDENTIALS_MISSING,
        REJECTED_EDITION_GATED,
        REJECTED_GATE_NOT_MET,
        REJECTED_INSECURE_TRANSPORT,
        REJECTED_NON_READONLY_IDENTITY,
        REJECTED_NOT_APPROVED,
        REJECTED_ORG_SCOPE,
        REJECTED_PERMISSION,
    }:
        status = "denied"
    else:
        status = "error"

    digest = hashlib.sha256(
        f"{case_id}:{phase}:{operation}:{disposition}:{attempts}".encode("utf-8")
    ).hexdigest()[:16]
    return {
        "event_id": f"fleet-api-health-{digest}",
        "timestamp": timestamp,
        "connector": "fleet-api-integration",
        "pinned_version": FLEET_PIN,
        "tenant_id": config.tenant_id or "unset",
        "org_id": config.org_id or "unset",
        "endpoint_host": endpoint_host,
        "phase": phase,
        "operation": operation,
        "status": status,
        "disposition": disposition,
        "error_type": error_type,
        "attempts": attempts,
        "retry_waits_seconds": [float(w) for w in retry_waits_seconds],
        "edition": edition or "unknown",
        "capabilities_discovered": capabilities_discovered,
        "redacted": True,
        "redacted_fields": redacted_fields,
        "detail": sanitized_detail,
    }
