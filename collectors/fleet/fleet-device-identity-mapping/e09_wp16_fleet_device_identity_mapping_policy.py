"""Policy, boundary guards, capability matrix, and redaction for Fleet device identity mapping.

Stdlib only (Python 3.12+). Executes zero network, socket, or process I/O.
Enforces Phase 2 Fleet instance/team/host installation identity mapping after
the Phase 1 passive-inventory gate and behind the E07 authorized enrollment /
device UUID gate:

- Never trust hostname, hardware serial, MAC address, or unverified host UUID
  alone to assign or collapse a tenant-local ``device_uuid``.
- Map Fleet ``(fleet_instance_id, team_id, host_id, installation_id)`` strictly
  via HMAC-SHA256 scoped installation tokens within one ``tenant_id`` through
  either an active verified/approved binding or an authorized E07 enrollment.
- Enforce version- (``fleet-v4.62.0``, ``osquery 5.14.1``), edition-
  (``free`` vs ``premium``), OS- (``linux``, ``macos``, ``windows``), and
  read-only Observer permission boundaries.
- Scrub tokens, enrollment markers, node keys, serials, and raw addresses from
  all health events, error details, and emitted observation metadata.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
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

E07_ENROLLMENT_CONTRACT = "UAD-E07-WP04-T01"
E07_DEVICE_UUID_CONTRACT = "UAD-E07-WP06-T01"
E02_IDENTITY_CONTRACT = "UAD-E02-WP06-T01"
COLLECTION_TARGET = "user_data"

UPSTREAM_LICENSE_EXPRESSION = "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary"
SELECTED_LICENSE_ROUTE = None
VENDORS_UPSTREAM_SOURCE = False

FLEET_API_PREFIX = "/api/v1/fleet/"
READ_ONLY_METHOD = "GET"
ALLOWED_READ_ONLY_ROLES = frozenset({"observer", "observer_plus"})
WRITE_ROLES = frozenset({"admin", "maintainer", "gitops"})
ADMIN_APPROVER_ROLES = frozenset({"owner", "admin"})
ALLOWED_EDITIONS = frozenset({"free", "premium"})
KNOWN_HOST_OSES = frozenset({"linux", "macos", "windows"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

MAX_MARKER_TTL_SECONDS = 900
DEFAULT_BINDING_SECRET = b"uad-synthetic-fleet-identity-key-v1"

# Dispositions
ACCEPTED = "accepted"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_YET_VERIFIED = "not-yet-verified"
PROHIBITED_WRITE = "prohibited_write"
REJECTED_AUTH = "rejected_auth"
REJECTED_CREDENTIALS_MISSING = "rejected_credentials_missing"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_ENROLLMENT_DENIED = "rejected_enrollment_denied"
REJECTED_GATE_NOT_MET = "rejected_gate_not_met"
REJECTED_INSECURE_TRANSPORT = "rejected_insecure_transport"
REJECTED_INVALID_REQUEST = "rejected_invalid_request"
REJECTED_NON_READONLY_IDENTITY = "rejected_non_readonly_identity"
REJECTED_NOT_APPROVED = "rejected_not_approved"
REJECTED_ORG_SCOPE = "rejected_org_scope"
REJECTED_PERMISSION = "rejected_permission"
REJECTED_REDIRECT = "rejected_redirect"
REJECTED_TENANT_MISMATCH = "rejected_tenant_mismatch"
REJECTED_TLS_ERROR = "rejected_tls_error"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
REJECTED_UNRESOLVED_BINDING = "rejected_unresolved_binding"
REJECTED_UNVERIFIED_SIGNAL = "rejected_unverified_signal"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_PARTIAL,
        NOT_YET_VERIFIED,
        PROHIBITED_WRITE,
        REJECTED_AUTH,
        REJECTED_CREDENTIALS_MISSING,
        REJECTED_EDITION_GATED,
        REJECTED_ENROLLMENT_DENIED,
        REJECTED_GATE_NOT_MET,
        REJECTED_INSECURE_TRANSPORT,
        REJECTED_INVALID_REQUEST,
        REJECTED_NON_READONLY_IDENTITY,
        REJECTED_NOT_APPROVED,
        REJECTED_ORG_SCOPE,
        REJECTED_PERMISSION,
        REJECTED_REDIRECT,
        REJECTED_TENANT_MISMATCH,
        REJECTED_TLS_ERROR,
        REJECTED_UNEXPECTED_RESULT,
        REJECTED_UNRESOLVED_BINDING,
        REJECTED_UNVERIFIED_SIGNAL,
    }
)

# Per-host mapping statuses
MAPPING_PRESERVED_APPROVED = "preserved_approved_link"
MAPPING_NEWLY_ENROLLED = "newly_enrolled"
MAPPING_RE_ENROLLED_NEW_UUID = "re_enrolled_new_uuid"
MAPPING_REFUSED_UNTRUSTED_HEURISTIC = "refused_untrusted_heuristic"
MAPPING_REFUSED_UNRESOLVED_BINDING = "refused_unresolved_binding"
MAPPING_REFUSED_TENANT_MISMATCH = "refused_tenant_mismatch"
MAPPING_REFUSED_ENROLLMENT_DENIED = "refused_enrollment_denied"
MAPPING_REFUSED_CAPABILITY_OR_SCOPE = "refused_capability_or_scope"

MAPPING_STATUSES = frozenset(
    {
        MAPPING_PRESERVED_APPROVED,
        MAPPING_NEWLY_ENROLLED,
        MAPPING_RE_ENROLLED_NEW_UUID,
        MAPPING_REFUSED_UNTRUSTED_HEURISTIC,
        MAPPING_REFUSED_UNRESOLVED_BINDING,
        MAPPING_REFUSED_TENANT_MISMATCH,
        MAPPING_REFUSED_ENROLLMENT_DENIED,
        MAPPING_REFUSED_CAPABILITY_OR_SCOPE,
    }
)

# Osquery table OS compatibility pinned at 5.14.1
ALLOWED_OSQUERY_TABLES_BY_OS: dict[str, frozenset[str]] = {
    "system_info": frozenset({"linux", "macos", "windows"}),
    "osquery_info": frozenset({"linux", "macos", "windows"}),
    "deb_packages": frozenset({"linux"}),
    "rpm_packages": frozenset({"linux"}),
    "apps": frozenset({"macos"}),
    "programs": frozenset({"windows"}),
}

ALLOWED_OSQUERY_IDENTITY_COLUMNS: dict[str, frozenset[str]] = {
    "system_info": frozenset({"hostname", "uuid", "hardware_vendor", "hardware_model"}),
    "osquery_info": frozenset({"instance_id", "uuid", "version", "config_hash"}),
}

UNTRUSTED_IDENTITY_SIGNALS = frozenset(
    {"hostname", "computer_name", "hardware_serial", "board_serial", "primary_mac", "primary_ip"}
)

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
        "node_key",
        "marker",
        "enrollment_marker",
        "password",
        "private_key",
        "hardware_serial",
        "board_serial",
        "primary_ip",
        "primary_mac",
    }
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_ISO_DT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)(?!\[REDACTED\])[A-Za-z0-9._\-+/=]+")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization|enroll[_-]?secret|node[_-]?key|marker)"
    r"(\s*[:=]\s*)(?:Bearer\s+)?([^\s,;\"'}]+)"
)
_HEX_SERIAL_RE = re.compile(r"\b[0-9a-fA-F]{32,64}\b")

_PROHIBITED_PATH_TOKENS = (
    "enroll_secret",
    "enrollment_profile",
    "/scripts/",
    "/queries/",
    "/lock",
    "/unlock",
    "/wipe",
    "/install",
    "/users",
)


class IdentityMappingError(Exception):
    """Base typed exception for Fleet device identity mapping failures."""

    disposition: str = REJECTED_UNEXPECTED_RESULT
    retryable: bool = False

    def __init__(
        self,
        detail: str,
        *,
        disposition: str | None = None,
        status_code: int | None = None,
        operation: str | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        if disposition is not None:
            self.disposition = disposition
        self.status_code = status_code
        self.operation = operation


class PrewireBoundaryError(IdentityMappingError):
    """Raised on pre-wire gate, config, credential, version, or write boundary failure."""


class AuthError(IdentityMappingError):
    disposition = REJECTED_AUTH


class ForbiddenError(IdentityMappingError):
    disposition = REJECTED_PERMISSION


class EditionGatedError(IdentityMappingError):
    disposition = REJECTED_EDITION_GATED


class ScopeMismatchError(IdentityMappingError):
    disposition = REJECTED_ORG_SCOPE


class TenantMismatchError(IdentityMappingError):
    disposition = REJECTED_TENANT_MISMATCH


class RedirectProhibitedError(IdentityMappingError):
    disposition = REJECTED_REDIRECT


class TlsVerificationError(IdentityMappingError):
    disposition = REJECTED_TLS_ERROR


class UntrustedIdentitySignalError(IdentityMappingError):
    disposition = REJECTED_UNVERIFIED_SIGNAL


class UnresolvedBindingError(IdentityMappingError):
    disposition = REJECTED_UNRESOLVED_BINDING


class EnrollmentGateError(IdentityMappingError):
    disposition = REJECTED_ENROLLMENT_DENIED


_DISPOSITION_ERROR_MAP: dict[str, type[IdentityMappingError]] = {
    REJECTED_GATE_NOT_MET: PrewireBoundaryError,
    REJECTED_NOT_APPROVED: PrewireBoundaryError,
    REJECTED_CREDENTIALS_MISSING: PrewireBoundaryError,
    REJECTED_INSECURE_TRANSPORT: PrewireBoundaryError,
    REJECTED_INVALID_REQUEST: PrewireBoundaryError,
    REJECTED_NON_READONLY_IDENTITY: PrewireBoundaryError,
    PROHIBITED_WRITE: PrewireBoundaryError,
    NOT_YET_VERIFIED: PrewireBoundaryError,
    REJECTED_AUTH: AuthError,
    REJECTED_PERMISSION: ForbiddenError,
    REJECTED_EDITION_GATED: EditionGatedError,
    REJECTED_ORG_SCOPE: ScopeMismatchError,
    REJECTED_TENANT_MISMATCH: TenantMismatchError,
    REJECTED_REDIRECT: RedirectProhibitedError,
    REJECTED_TLS_ERROR: TlsVerificationError,
    REJECTED_UNVERIFIED_SIGNAL: UntrustedIdentitySignalError,
    REJECTED_UNRESOLVED_BINDING: UnresolvedBindingError,
    REJECTED_ENROLLMENT_DENIED: EnrollmentGateError,
}


def build_typed_error(
    disposition: str,
    detail: str,
    *,
    status_code: int | None = None,
    operation: str | None = None,
    extra_secrets: Sequence[str] = (),
) -> IdentityMappingError:
    scrubbed, _ = redact_text(detail, extra_secrets)
    cls = _DISPOSITION_ERROR_MAP.get(disposition, IdentityMappingError)
    return cls(
        scrubbed,
        disposition=disposition,
        status_code=status_code,
        operation=operation,
    )


def describe_typed_error(err: IdentityMappingError) -> dict[str, Any]:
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
    id: str
    method: str
    path_template: str
    editions: frozenset[str]
    host_oses: frozenset[str]
    permission: str
    phase: str
    gates: tuple[str, ...] = ()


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
        phase="inventory",
        gates=("phase1-passive-gate", "e07-enrollment-or-binding"),
    ),
    OperationSpec(
        id="fleet-hosts-team-filter",
        method="GET",
        path_template="/api/v1/fleet/hosts?team_id={team_id}",
        editions=frozenset({"premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        phase="inventory",
        gates=("edition:premium", "team-scope"),
    ),
    OperationSpec(
        id="fleet-host-detail",
        method="GET",
        path_template="/api/v1/fleet/hosts/{id}",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        phase="inventory",
        gates=("phase1-passive-gate", "e07-enrollment-or-binding"),
    ),
    OperationSpec(
        id="fleet-teams-list",
        method="GET",
        path_template="/api/v1/fleet/teams",
        editions=frozenset({"premium"}),
        host_oses=frozenset({"any"}),
        permission="observer",
        phase="inventory",
        gates=("edition:premium",),
    ),
    OperationSpec(
        id="fleet-host-mdm",
        method="GET",
        path_template="/api/v1/fleet/hosts/{id}/mdm",
        editions=frozenset({"free", "premium"}),
        host_oses=frozenset({"macos", "windows"}),
        permission="observer",
        phase="inventory",
        gates=("os:macos", "os:windows", "mdm-required"),
    ),
)

_EXACT_PATHS: dict[str, OperationSpec] = {
    "/api/v1/fleet/version": APPROVED_OPERATIONS[0],
    "/api/v1/fleet/me": APPROVED_OPERATIONS[1],
    "/api/v1/fleet/hosts": APPROVED_OPERATIONS[2],
    "/api/v1/fleet/teams": APPROVED_OPERATIONS[5],
}
_HOST_DETAIL_RE = re.compile(r"^/api/v1/fleet/hosts/(\d+)$")
_HOST_MDM_RE = re.compile(r"^/api/v1/fleet/hosts/(\d+)/mdm$")


@dataclass(frozen=True)
class MappingConfig:
    tenant_id: str
    passive_inventory_gate_passed: bool = True
    tenant_approved: bool = True
    allow_hostname_alone: bool = False
    allow_serial_alone: bool = False
    now: str = "2026-01-01T00:00:00Z"


@dataclass(frozen=True)
class ServerConfig:
    fleet_instance_id: str
    org_id: str
    base_url: str
    expected_edition: str | None = None
    allowed_team_ids: tuple[int, ...] = ()
    team_scope_required: bool = False
    tls_verify: bool = True
    operator_dns_resolved: bool = True
    token: str | None = None


@dataclass(frozen=True)
class Decision:
    allowed: bool
    disposition: str
    detail: str
    operation: OperationSpec | None = None


@dataclass(frozen=True)
class HandshakeOutcome:
    disposition: str
    detail: str
    server_version: str | None = None
    edition: str | None = None
    allowed_team_ids: tuple[int, ...] | None = None


def parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _ISO_DT_RE.fullmatch(value):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def is_valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(_UUID_RE.fullmatch(value))


def scoped_installation_token(
    secret: bytes,
    *,
    tenant_id: str,
    fleet_instance_id: str,
    team_id: int | None,
    host_id: int,
    installation_id: str,
) -> str:
    """Compute E02-aligned HMAC-SHA256 scoped token for a Fleet installation."""
    team_part = "none" if team_id is None else str(team_id)
    source_id = f"fleet:{fleet_instance_id}"
    local_id = f"team={team_part}|host={host_id}|inst={installation_id}"
    message = "\x1f".join((tenant_id, source_id, local_id)).encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def marker_sha256(marker: str) -> str:
    return "sha256:" + hashlib.sha256(marker.encode("utf-8")).hexdigest()


def _is_valid_dns_hostname(host: str) -> bool:
    if not host or host.lower() == "localhost" or host.lower().endswith(".localhost"):
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    labels = host.rstrip(".").split(".")
    return bool(labels) and all(_DNS_LABEL_RE.fullmatch(lbl) for lbl in labels)


def redact_text(
    text: str, extra_secrets: Sequence[str] = ()
) -> tuple[str, tuple[str, ...]]:
    scrubbed = str(text)
    redacted_markers: set[str] = set()
    for secret in extra_secrets:
        if secret and secret in scrubbed:
            scrubbed = scrubbed.replace(secret, "[REDACTED]")
            redacted_markers.add("credential")

    def _bearer_repl(match: re.Match[str]) -> str:
        redacted_markers.add("bearer")
        return f"{match.group(1)}[REDACTED]"

    def _kv_repl(match: re.Match[str]) -> str:
        redacted_markers.add(match.group(1).lower())
        return f"{match.group(1)}{match.group(2)}[REDACTED]"

    scrubbed = _BEARER_RE.sub(_bearer_repl, scrubbed)
    scrubbed = _KV_SECRET_RE.sub(_kv_repl, scrubbed)
    if _HEX_SERIAL_RE.search(scrubbed):
        scrubbed = _HEX_SERIAL_RE.sub("[REDACTED]", scrubbed)
        redacted_markers.add("hex_serial")
    return scrubbed, tuple(sorted(redacted_markers))


def scrub_mapping(
    value: Any, extra_secrets: Sequence[str] = ()
) -> tuple[Any, tuple[str, ...]]:
    dropped: set[str] = set()

    def _walk(item: Any) -> Any:
        if isinstance(item, Mapping):
            cleaned: dict[str, Any] = {}
            for raw_k, raw_v in item.items():
                key = str(raw_k)
                lowered = key.lower()
                if lowered in SENSITIVE_FIELD_NAMES or any(
                    tok in lowered for tok in ("token", "secret", "password", "node_key")
                ):
                    dropped.add(key)
                    cleaned[key] = "[REDACTED]"
                else:
                    cleaned[key] = _walk(raw_v)
            return cleaned
        if isinstance(item, list):
            return [_walk(v) for v in item]
        if isinstance(item, tuple):
            return [_walk(v) for v in item]
        if isinstance(item, str):
            scrubbed, _ = redact_text(item, extra_secrets)
            return scrubbed
        return item

    return _walk(value), tuple(sorted(dropped))


def validate_mapping_config(cfg: MappingConfig) -> Decision:
    if not cfg.passive_inventory_gate_passed:
        return Decision(
            False,
            REJECTED_GATE_NOT_MET,
            "Phase 1 passive inventory gate has not passed",
        )
    if not cfg.tenant_approved:
        return Decision(
            False,
            REJECTED_NOT_APPROVED,
            "tenant has not approved Phase 2 Fleet identity mapping",
        )
    if not is_valid_uuid(cfg.tenant_id):
        return Decision(
            False,
            REJECTED_INVALID_REQUEST,
            "tenant_id must be a lowercase UUID",
        )
    if parse_utc(cfg.now) is None:
        return Decision(
            False,
            REJECTED_INVALID_REQUEST,
            "clock 'now' must be an ISO-8601 UTC timestamp",
        )
    if cfg.allow_hostname_alone or cfg.allow_serial_alone:
        return Decision(
            False,
            REJECTED_UNVERIFIED_SIGNAL,
            "hostname-alone and hardware-serial-alone identity matching are permanently forbidden",
        )
    return Decision(True, ACCEPTED, "mapping configuration approved")


def validate_server_config(cfg: ServerConfig) -> Decision:
    if not cfg.fleet_instance_id or not cfg.org_id:
        return Decision(
            False,
            REJECTED_INVALID_REQUEST,
            "fleet_instance_id and org_id are required",
        )
    if not cfg.tls_verify:
        return Decision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            "tls_verify=false is prohibited",
        )
    if not cfg.operator_dns_resolved:
        return Decision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            "operator-supplied DNS resolution must be verified before connection",
        )
    parsed = urlparse(cfg.base_url)
    if (
        parsed.scheme.lower() != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or not _is_valid_dns_hostname(parsed.hostname or "")
    ):
        return Decision(
            False,
            REJECTED_INSECURE_TRANSPORT,
            "base_url must be a clean https:// operator DNS origin without credentials or path",
        )
    if not isinstance(cfg.token, str) or not cfg.token.strip():
        return Decision(
            False,
            REJECTED_CREDENTIALS_MISSING,
            "runtime Fleet API token is missing or empty",
        )
    if cfg.expected_edition is not None and cfg.expected_edition not in ALLOWED_EDITIONS:
        return Decision(
            False,
            REJECTED_INVALID_REQUEST,
            f"unsupported expected_edition {cfg.expected_edition!r}",
        )
    if cfg.team_scope_required and not cfg.allowed_team_ids:
        return Decision(
            False,
            REJECTED_ORG_SCOPE,
            "team_scope_required=true requires non-empty allowed_team_ids",
        )
    return Decision(True, ACCEPTED, "server configuration valid")


def evaluate_request(
    method: str,
    path: str,
    query: Mapping[str, Any] | None = None,
    *,
    host_os: str | None = None,
) -> Decision:
    norm_method = method.strip().upper()
    norm_path = path.strip()
    if norm_method != READ_ONLY_METHOD:
        return Decision(
            False,
            PROHIBITED_WRITE,
            f"non-GET method {norm_method!r} is prohibited",
        )
    lowered = norm_path.lower()
    if not lowered.startswith(FLEET_API_PREFIX) or any(
        tok in lowered for tok in _PROHIBITED_PATH_TOKENS
    ):
        return Decision(
            False,
            PROHIBITED_WRITE,
            f"path {norm_path!r} is outside read-only Fleet inventory surface",
        )
    spec = _EXACT_PATHS.get(norm_path)
    if spec is None and _HOST_DETAIL_RE.fullmatch(norm_path):
        spec = APPROVED_OPERATIONS[4]
    elif spec is None and _HOST_MDM_RE.fullmatch(norm_path):
        spec = APPROVED_OPERATIONS[6]
    if spec is None:
        return Decision(
            False,
            REJECTED_NOT_APPROVED,
            f"path {norm_path!r} is not in approved capability table",
        )
    if host_os is not None:
        if host_os not in KNOWN_HOST_OSES:
            return Decision(
                False,
                NOT_YET_VERIFIED,
                f"host OS {host_os!r} is not yet verified",
            )
        if "any" not in spec.host_oses and host_os not in spec.host_oses:
            return Decision(
                False,
                REJECTED_NOT_APPROVED,
                f"operation {spec.id} is gated to {sorted(spec.host_oses)}, not {host_os!r}",
            )
    if query and "team_id" in query and spec.id not in {"fleet-hosts-list", "fleet-hosts-team-filter"}:
        return Decision(
            False,
            REJECTED_INVALID_REQUEST,
            f"team_id query parameter is not supported on {spec.id}",
        )
    return Decision(True, ACCEPTED, "read-only operation approved", spec)


def evaluate_handshake(
    mapping_cfg: MappingConfig,
    server_cfg: ServerConfig,
    version_body: Mapping[str, Any],
    me_body: Mapping[str, Any],
) -> HandshakeOutcome:
    raw_version = version_body.get("version")
    if raw_version != FLEET_VERSION:
        return HandshakeOutcome(
            NOT_YET_VERIFIED,
            f"server version {raw_version!r} differs from pinned {FLEET_VERSION!r}",
            server_version=str(raw_version) if raw_version is not None else None,
        )
    edition = str(version_body.get("edition") or "").lower()
    if edition not in ALLOWED_EDITIONS:
        return HandshakeOutcome(
            NOT_YET_VERIFIED,
            f"unknown Fleet edition {edition!r}",
            server_version=FLEET_VERSION,
        )
    if server_cfg.expected_edition is not None and edition != server_cfg.expected_edition:
        return HandshakeOutcome(
            REJECTED_EDITION_GATED,
            f"server edition {edition!r} does not match expected {server_cfg.expected_edition!r}",
            server_version=FLEET_VERSION,
            edition=edition,
        )

    me_tenant = me_body.get("tenant_id")
    if me_tenant is not None and me_tenant != mapping_cfg.tenant_id:
        return HandshakeOutcome(
            REJECTED_TENANT_MISMATCH,
            f"/me tenant_id {me_tenant!r} mismatches configured tenant {mapping_cfg.tenant_id!r}",
            server_version=FLEET_VERSION,
            edition=edition,
        )

    me_org = me_body.get("org_id")
    if me_org != server_cfg.org_id:
        return HandshakeOutcome(
            REJECTED_ORG_SCOPE,
            f"/me org_id {me_org!r} mismatches configured org_id {server_cfg.org_id!r}",
            server_version=FLEET_VERSION,
            edition=edition,
        )

    user = me_body.get("user")
    if not isinstance(user, Mapping):
        return HandshakeOutcome(
            REJECTED_UNEXPECTED_RESULT,
            "/me missing 'user' object",
            server_version=FLEET_VERSION,
            edition=edition,
        )
    if user.get("api_only") is not True:
        return HandshakeOutcome(
            REJECTED_NON_READONLY_IDENTITY,
            "Fleet API identity must be api_only=true",
            server_version=FLEET_VERSION,
            edition=edition,
        )
    global_role = user.get("global_role")
    teams = user.get("teams")
    if global_role is not None:
        if global_role in WRITE_ROLES or global_role not in ALLOWED_READ_ONLY_ROLES:
            return HandshakeOutcome(
                REJECTED_NON_READONLY_IDENTITY,
                f"global_role {global_role!r} is not read-only observer",
                server_version=FLEET_VERSION,
                edition=edition,
            )
        token_team_ids: tuple[int, ...] | None = (
            server_cfg.allowed_team_ids if server_cfg.allowed_team_ids else None
        )
    else:
        if not isinstance(teams, list) or not teams:
            return HandshakeOutcome(
                REJECTED_NON_READONLY_IDENTITY,
                "user has neither global_role nor team roles",
                server_version=FLEET_VERSION,
                edition=edition,
            )
        team_ids: list[int] = []
        for entry in teams:
            if not isinstance(entry, Mapping):
                return HandshakeOutcome(
                    REJECTED_UNEXPECTED_RESULT,
                    "team role entry must be an object",
                    server_version=FLEET_VERSION,
                    edition=edition,
                )
            role = entry.get("role")
            tid = entry.get("id")
            if role not in ALLOWED_READ_ONLY_ROLES:
                return HandshakeOutcome(
                    REJECTED_NON_READONLY_IDENTITY,
                    f"team role {role!r} is not read-only observer",
                    server_version=FLEET_VERSION,
                    edition=edition,
                )
            if isinstance(tid, bool) or not isinstance(tid, int):
                return HandshakeOutcome(
                    REJECTED_UNEXPECTED_RESULT,
                    "team id must be an integer",
                    server_version=FLEET_VERSION,
                    edition=edition,
                )
            team_ids.append(tid)
        token_team_ids = tuple(sorted(set(team_ids)))
        if server_cfg.allowed_team_ids and not set(server_cfg.allowed_team_ids) <= set(
            token_team_ids
        ):
            return HandshakeOutcome(
                REJECTED_ORG_SCOPE,
                "configured allowed_team_ids exceed token team permissions",
                server_version=FLEET_VERSION,
                edition=edition,
            )

    return HandshakeOutcome(
        ACCEPTED,
        "handshake verified at fleet-v4.62.0",
        server_version=FLEET_VERSION,
        edition=edition,
        allowed_team_ids=token_team_ids,
    )


def validate_osquery_evidence(
    evidence: Mapping[str, Any], *, host_os: str
) -> tuple[dict[str, Any] | None, tuple[str, ...], str | None, str | None]:
    """Validate recorded osquery evidence for OS compatibility and safe projection.

    Returns ``(projected_evidence, dropped_fields, error_disposition, detail)``.
    """
    if host_os not in KNOWN_HOST_OSES:
        return (
            None,
            (),
            NOT_YET_VERIFIED,
            f"host OS {host_os!r} is not verified for osquery {OSQUERY_PIN}",
        )
    table = evidence.get("table")
    rows = evidence.get("rows")
    if not isinstance(table, str) or table not in ALLOWED_OSQUERY_TABLES_BY_OS:
        return (
            None,
            (),
            REJECTED_NOT_APPROVED,
            f"osquery table {table!r} is not in allowlisted 5.14.1 evidence tables",
        )
    supported_oses = ALLOWED_OSQUERY_TABLES_BY_OS[table]
    if host_os not in supported_oses:
        return (
            None,
            (),
            NOT_YET_VERIFIED,
            f"osquery table {table!r} is unsupported on host OS {host_os!r} at {OSQUERY_PIN}",
        )
    if not isinstance(rows, list):
        return None, (), REJECTED_INVALID_REQUEST, "recorded osquery rows must be a list"

    allow_cols = ALLOWED_OSQUERY_IDENTITY_COLUMNS.get(table, frozenset())
    dropped: set[str] = set()
    projected_rows: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            return None, (), REJECTED_INVALID_REQUEST, "recorded osquery row must be a mapping"
        proj: dict[str, Any] = {}
        for col in sorted(allow_cols):
            if col in row:
                proj[col] = row[col]
        for extra_col in set(row) - allow_cols:
            dropped.add(str(extra_col))
        projected_rows.append(proj)

    return (
        {
            "table": table,
            "osquery_pin": OSQUERY_PIN,
            "host_os": host_os,
            "rows": projected_rows,
            "untrusted_identity_fields": sorted(dropped & UNTRUSTED_IDENTITY_SIGNALS),
        },
        tuple(sorted(dropped)),
        None,
        None,
    )


def build_health_event(
    *,
    case_id: str,
    tenant_id: str,
    fleet_instance_ids: Sequence[str],
    disposition: str,
    detail: str,
    error_type: str | None,
    mapped_count: int,
    unresolved_count: int,
    refused_count: int,
    extra_secrets: Sequence[str] = (),
    extra_redacted_fields: Sequence[str] = (),
) -> dict[str, Any]:
    scrubbed_detail, markers = redact_text(detail, extra_secrets)
    redacted_fields = sorted(set(markers) | set(extra_redacted_fields))
    if disposition == ACCEPTED:
        status = "healthy"
    elif disposition == ACCEPTED_PARTIAL:
        status = "degraded"
    elif disposition in {
        REJECTED_AUTH,
        REJECTED_PERMISSION,
        REJECTED_EDITION_GATED,
        REJECTED_GATE_NOT_MET,
        REJECTED_NOT_APPROVED,
        REJECTED_CREDENTIALS_MISSING,
        REJECTED_NON_READONLY_IDENTITY,
        REJECTED_ORG_SCOPE,
        REJECTED_TENANT_MISMATCH,
        REJECTED_ENROLLMENT_DENIED,
        PROHIBITED_WRITE,
    }:
        status = "denied"
    else:
        status = "error"

    return {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "tenant_id": tenant_id,
        "fleet_instance_ids": list(fleet_instance_ids),
        "status": status,
        "disposition": disposition,
        "error_type": error_type,
        "mapped_count": mapped_count,
        "unresolved_count": unresolved_count,
        "refused_count": refused_count,
        "redacted": True,
        "redacted_fields": redacted_fields,
        "detail": scrubbed_detail,
    }
