"""Policy, boundary guards, capability discovery, and redaction for Fleet integration.

Stdlib only (Python 3.12+). This module performs zero network, socket, or
process I/O. It enforces the Phase 2 Fleet server connector boundary after the
Phase 1 passive-inventory gate:

- HTTPS only, with TLS certificate verification strictly required.
- Operator-supplied DNS hostname and approved tenant/organization configuration;
  no autodiscovery, arbitrary endpoints, or raw IP/loopback bypasses.
- Read-only API-only Observer identity (`observer` / `observer_plus`,
  `api_only: true`); non-read-only roles and missing credentials fail closed.
- Zero enqueue, install, enrollment, script execution, live query, or other
  write operations: every mutating or secret-bearing path is rejected pre-wire.
- Bounded retries with explicit ceilings and retry-after caps.
- Redacted health events that scrub tokens, secrets, host serials, and raw
  addresses before leaving the connector.

Pinned upstream: Fleet ``fleet-v4.62.0``
(commit ``0105dc68e6d702a911db54f99206d0dfff8f0d3f``) and osquery ``5.14.1``.
No upstream source is vendored here (``SELECTED_LICENSE_ROUTE = None``).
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

MAX_RETRIES_CEILING = 3
DEFAULT_MAX_RETRIES = 2
DEFAULT_BACKOFF_SECONDS = (1.0, 2.0, 4.0)
DEFAULT_RETRY_AFTER_CAP_SECONDS = 300
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_PER_PAGE = 100
DEFAULT_MAX_PAGES = 100

# Dispositions aligned with fleet-architecture-assessment.json plus connector boundaries.
ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_YET_VERIFIED = "not-yet-verified"
PROHIBITED_WRITE = "prohibited_write"
REJECTED_AUTH = "rejected_auth"
REJECTED_CREDENTIALS_MISSING = "rejected_credentials_missing"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_GATE_NOT_MET = "rejected_gate_not_met"
REJECTED_INSECURE_TRANSPORT = "rejected_insecure_transport"
REJECTED_INVALID_REQUEST = "rejected_invalid_request"
REJECTED_NON_READONLY_IDENTITY = "rejected_non_readonly_identity"
REJECTED_NOT_APPROVED = "rejected_not_approved"
REJECTED_ORG_SCOPE = "rejected_org_scope"
REJECTED_PERMISSION = "rejected_permission"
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
        REJECTED_EDITION_GATED,
        REJECTED_GATE_NOT_MET,
        REJECTED_INSECURE_TRANSPORT,
        REJECTED_INVALID_REQUEST,
        REJECTED_NON_READONLY_IDENTITY,
        REJECTED_NOT_APPROVED,
        REJECTED_ORG_SCOPE,
        REJECTED_PERMISSION,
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
    400: REJECTED_INVALID_REQUEST,
    401: REJECTED_AUTH,
    402: REJECTED_EDITION_GATED,
    403: REJECTED_PERMISSION,
    404: UNKNOWN_TARGET,
    422: REJECTED_INVALID_REQUEST,
    429: RETRYABLE_RATE_LIMITED,
}

# Sensitive keys and patterns scrubbed from all health events and projected outputs.
SENSITIVE_FIELD_NAMES = frozenset(
    {
        "authorization",
        "bearer",
        "token",
        "api_token",
        "access_token",
        "refresh_token",
        "api_key",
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


@dataclass(frozen=True)
class OperationSpec:
    """Version-, edition-, OS-, and permission-pinned Fleet REST operation."""

    id: str
    method: str
    path_template: str
    editions: frozenset[str]
    host_oses: frozenset[str]
    permission: str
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
        gates=("experimental",),
    ),
    OperationSpec(
        id="fleet-software-versions",
        method="GET",
        path_template="/api/v1/fleet/software/versions",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
    ),
    OperationSpec(
        id="fleet-labels-list",
        method="GET",
        path_template="/api/v1/fleet/labels",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
    ),
    OperationSpec(
        id="fleet-labels-hosts",
        method="GET",
        path_template="/api/v1/fleet/labels/{id}/hosts",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
    ),
    OperationSpec(
        id="fleet-teams-list",
        method="GET",
        path_template="/api/v1/fleet/teams",
        editions=frozenset({"premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        gates=("edition:premium",),
    ),
)

_APPROVED_BY_TEMPLATE = {op.path_template: op for op in APPROVED_OPERATIONS}

# Explicit write/enqueue/install/enrollment path prefixes or suffixes that must fail closed.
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
    """Operator-supplied, tenant-approved Fleet connector configuration."""

    tenant_id: str
    org_id: str
    base_url: str
    tenant_approved: bool = True
    passive_inventory_gate_passed: bool = True
    operator_dns_resolved: bool = True
    tls_verify: bool = True
    expected_edition: str | None = None
    allowed_team_ids: tuple[int, ...] = ()
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_after_cap_seconds: int = DEFAULT_RETRY_AFTER_CAP_SECONDS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    per_page: int = DEFAULT_PER_PAGE
    max_pages: int = DEFAULT_MAX_PAGES


@dataclass(frozen=True)
class BoundaryDecision:
    """Result of a pre-wire configuration, credential, request, or handshake check."""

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
        return False  # Raw IP literals are disallowed; operator must supply DNS.
    except ValueError:
        pass
    labels = lowered.split(".")
    if len(labels) < 2:
        return False
    return all(_DNS_LABEL_RE.fullmatch(label) is not None for label in labels)


def validate_operator_config(config: OperatorConfig) -> BoundaryDecision:
    """Validate Phase 1 gate, tenant approval, HTTPS, TLS, DNS, and retry bounds."""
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
            "Fleet connector is not approved for this tenant",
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
    if config.expected_edition is not None and config.expected_edition not in ALLOWED_EDITIONS:
        return BoundaryDecision(
            False,
            REJECTED_INVALID_REQUEST,
            f"expected_edition must be one of {sorted(ALLOWED_EDITIONS)} or None",
        )
    return BoundaryDecision(True, ACCEPTED, f"https://{host}")


def validate_credentials(token: str | None) -> BoundaryDecision:
    """Fail closed when bearer credentials are missing or blank."""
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


def evaluate_request(method: str, path: str, query: Mapping[str, Any] | None = None) -> BoundaryDecision:
    """Enforce read-only Observer boundary; refuse all write/enqueue/install/enroll ops."""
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
            f"{upper_method} {path_only} is prohibited: enqueue, install, enroll, and write operations are blocked",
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


def evaluate_handshake(
    config: OperatorConfig,
    version_body: Any,
    me_body: Any,
    teams_probe_status: int | None = None,
) -> HandshakeResult:
    """Verify pinned Fleet version, read-only identity, org scope, and edition."""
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
    allowed_team_ids: tuple[int, ...] | None = ()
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
        allowed_team_ids = None  # Global read-only token sees all teams in the org.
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
        allowed_team_ids = tuple(sorted(set(team_ids)))

    # Edition discovery: explicit probe status takes precedence over config hint.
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
            allowed_team_ids=allowed_team_ids,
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
        allowed_team_ids=allowed_team_ids,
        capabilities=capabilities,
        detail="synthetic handshake verified pinned version, read-only identity, and org scope",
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
            "gates": list(op.gates),
        }
    return {
        "pinned_version": FLEET_PIN,
        "server_version": server_version,
        "edition": effective_edition,
        "roles": list(roles),
        "read_only": True,
        "write_operations_allowed": False,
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
        "event_id": f"fleet-health-{digest}",
        "timestamp": timestamp,
        "connector": "fleet-server-integration",
        "pinned_version": FLEET_PIN,
        "tenant_id": config.tenant_id or "unset",
        "org_id": config.org_id or "unset",
        "endpoint_host": endpoint_host,
        "phase": phase,
        "operation": operation,
        "status": status,
        "disposition": disposition,
        "attempts": attempts,
        "retry_waits_seconds": [float(w) for w in retry_waits_seconds],
        "edition": edition or "unknown",
        "capabilities_discovered": capabilities_discovered,
        "redacted": True,
        "redacted_fields": redacted_fields,
        "detail": sanitized_detail,
    }
