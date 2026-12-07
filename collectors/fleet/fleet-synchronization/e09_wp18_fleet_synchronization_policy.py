"""Policy, capability surface, checkpoint guards, and redaction for Fleet synchronization.

Stdlib only (Python 3.12+). Phase 2 passive inventory synchronization policy
operating strictly after the Phase 1 passive inventory gate. Executes zero
network, socket, filesystem scan, privilege elevation, or live osquery runtime
operations.

Pinned upstream references (no upstream source vendored):
- Fleet: ``fleet-v4.62.0`` (``0105dc68e6d702a911db54f99206d0dfff8f0d3f``)
- osquery: ``5.14.1``
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import re
import sys
from typing import Any


def _load_sibling(module_name: str, path: Path):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[2]
wp03_policy = _load_sibling(
    "e09_wp03_fleet_api_integration_policy",
    _ROOT / "collectors/fleet/fleet-api-integration/e09_wp03_fleet_api_integration_policy.py",
)

SCHEMA_VERSION = "1.0.0"
ENVELOPE_SCHEMA_VERSION = "2.0.0"
FLEET_PIN = wp03_policy.FLEET_PIN
FLEET_VERSION = wp03_policy.FLEET_VERSION
FLEET_COMMIT = wp03_policy.FLEET_COMMIT
FLEET_DOCS_URL = wp03_policy.FLEET_DOCS_URL
OSQUERY_PIN = wp03_policy.OSQUERY_PIN
COLLECTOR_VERSION = "uad-fleet-synchronization/1.0.0"

UPSTREAM_LICENSE_EXPRESSION = wp03_policy.UPSTREAM_LICENSE_EXPRESSION
SELECTED_LICENSE_ROUTE = None
VENDORS_UPSTREAM_SOURCE = False

USER_DATA_COLLECTION = "user_data"
SOFTWARE_CATALOG_COLLECTION = "software_catalog"
HARDWARE_CATALOG_COLLECTION = "hardware_catalog"

SYNC_MODES = frozenset({"snapshot", "incremental", "recorded-osquery"})
SYNC_RUN_STATUSES = frozenset({"idle", "staging", "interrupted", "committed", "aborted"})
CRASH_POINTS = frozenset({"after_staged_page", "before_checkpoint_advance"})

REMOVAL_POLICY = "explicit_only"
ALLOW_IMPLICIT_PRUNING = False
STAGE_BEFORE_CHECKPOINT_ADVANCE = True
PROTECT_CURRENT_READS_DURING_PARTIAL_SYNC = True

ALLOWED_EDITIONS = wp03_policy.ALLOWED_EDITIONS
KNOWN_HOST_OSES = wp03_policy.KNOWN_HOST_OSES
UNSUPPORTED_MOBILE_OSES = frozenset({"ios", "ipados", "android"})
ALLOWED_READ_ONLY_ROLES = wp03_policy.ALLOWED_READ_ONLY_ROLES
REDIRECT_STATUS_CODES = wp03_policy.REDIRECT_STATUS_CODES

MAX_RETRIES_CEILING = wp03_policy.MAX_RETRIES_CEILING
DEFAULT_MAX_RETRIES = wp03_policy.DEFAULT_MAX_RETRIES
DEFAULT_TIMEOUT_SECONDS = wp03_policy.DEFAULT_TIMEOUT_SECONDS
DEFAULT_RETRY_AFTER_CAP_SECONDS = wp03_policy.DEFAULT_RETRY_AFTER_CAP_SECONDS
DEFAULT_PER_PAGE = wp03_policy.DEFAULT_PER_PAGE
MAX_PER_PAGE = wp03_policy.MAX_PER_PAGE
DEFAULT_MAX_PAGES = wp03_policy.DEFAULT_MAX_PAGES
MAX_PAGES_CEILING = wp03_policy.MAX_PAGES_CEILING
DEFAULT_MAX_RECORDS = wp03_policy.DEFAULT_MAX_RECORDS
MAX_RECORDS_CEILING = wp03_policy.MAX_RECORDS_CEILING

# Dispositions
ACCEPTED = wp03_policy.ACCEPTED
ACCEPTED_EMPTY = wp03_policy.ACCEPTED_EMPTY
ACCEPTED_PARTIAL = wp03_policy.ACCEPTED_PARTIAL
INTERRUPTED_STAGED = "interrupted_staged"
NOT_YET_VERIFIED = wp03_policy.NOT_YET_VERIFIED
PROHIBITED_WRITE = wp03_policy.PROHIBITED_WRITE
REJECTED_AUTH = wp03_policy.REJECTED_AUTH
REJECTED_CREDENTIALS_MISSING = wp03_policy.REJECTED_CREDENTIALS_MISSING
REJECTED_DUPLICATE_CURSOR = wp03_policy.REJECTED_DUPLICATE_CURSOR
REJECTED_EDITION_GATED = wp03_policy.REJECTED_EDITION_GATED
REJECTED_GATE_NOT_MET = wp03_policy.REJECTED_GATE_NOT_MET
REJECTED_INCOMPATIBLE_FIELD = wp03_policy.REJECTED_INCOMPATIBLE_FIELD
REJECTED_INSECURE_TRANSPORT = wp03_policy.REJECTED_INSECURE_TRANSPORT
REJECTED_INVALID_REQUEST = wp03_policy.REJECTED_INVALID_REQUEST
REJECTED_NON_READONLY_IDENTITY = wp03_policy.REJECTED_NON_READONLY_IDENTITY
REJECTED_NOT_APPROVED = wp03_policy.REJECTED_NOT_APPROVED
REJECTED_ORG_SCOPE = wp03_policy.REJECTED_ORG_SCOPE
REJECTED_PERMISSION = wp03_policy.REJECTED_PERMISSION
REJECTED_REDIRECT = wp03_policy.REJECTED_REDIRECT
REJECTED_SCOPE_REVOKED = "rejected_scope_revoked"
REJECTED_TENANT_MISMATCH = "rejected_tenant_mismatch"
REJECTED_TLS_ERROR = wp03_policy.REJECTED_TLS_ERROR
REJECTED_UNEXPECTED_RESULT = wp03_policy.REJECTED_UNEXPECTED_RESULT
RETRYABLE_RATE_LIMITED = wp03_policy.RETRYABLE_RATE_LIMITED
RETRYABLE_UPSTREAM_ERROR = wp03_policy.RETRYABLE_UPSTREAM_ERROR
UNSUPPORTED_FOR_OS = "unsupported_for_os"

DISPOSITIONS = frozenset(
    set(wp03_policy.DISPOSITIONS)
    | {
        INTERRUPTED_STAGED,
        REJECTED_SCOPE_REVOKED,
        REJECTED_TENANT_MISMATCH,
        UNSUPPORTED_FOR_OS,
    }
)

# Extra sensitive / PII keys stripped in addition to wp03_policy.SENSITIVE_FIELD_NAMES.
EXTRA_SENSITIVE_FIELDS = frozenset(
    {
        "hostname",
        "computer_name",
        "display_name",
        "email",
        "username",
        "node_key",
        "enroll_secret",
        "enroll_secrets",
        "x-fleet-token",
        "cookie",
        "set-cookie",
        "authorization",
    }
)
SENSITIVE_FIELD_NAMES = wp03_policy.SENSITIVE_FIELD_NAMES | EXTRA_SENSITIVE_FIELDS

ALLOWED_OSQUERY_SNAPSHOT_TABLES = frozenset(
    {
        "system_info",
        "cpu_info",
        "memory_info",
        "os_version",
        "deb_packages",
        "rpm_packages",
        "apps",
        "programs",
    }
)

ALLOWED_OSQUERY_OS_TABLES: dict[str, frozenset[str]] = {
    "system_info": KNOWN_HOST_OSES,
    "cpu_info": KNOWN_HOST_OSES,
    "memory_info": KNOWN_HOST_OSES,
    "os_version": KNOWN_HOST_OSES,
    "deb_packages": frozenset({"linux"}),
    "rpm_packages": frozenset({"linux"}),
    "apps": frozenset({"macos"}),
    "programs": frozenset({"windows"}),
}

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class SyncInterruptedError(wp03_policy.FleetApiError):
    """Raised when the synthetic adapter crashes or interrupts after/during staging."""

    disposition = INTERRUPTED_STAGED
    retryable = True


class ScopeRevokedError(wp03_policy.FleetApiError):
    """Raised when auth, permission, or tenant/team scope is revoked mid-sync."""

    disposition = REJECTED_SCOPE_REVOKED
    retryable = False


class TenantIsolationError(wp03_policy.FleetApiError):
    """Raised when a cross-tenant state access or mismatch occurs."""

    disposition = REJECTED_TENANT_MISMATCH
    retryable = False


class UnsupportedOsError(wp03_policy.FleetApiError):
    """Raised when an endpoint or osquery table is unsupported for the host OS."""

    disposition = UNSUPPORTED_FOR_OS
    retryable = False


class VersionGateError(wp03_policy.FleetApiError):
    """Raised when Fleet or osquery version does not match verified pins."""

    disposition = NOT_YET_VERIFIED
    retryable = False


@dataclass(frozen=True)
class SyncCapabilitySpec:
    """Version-, edition-, OS-, and permission-scoped sync capability contract."""

    capability_id: str
    method_or_mode: str
    path_pattern: str
    sync_modes: tuple[str, ...]
    editions: tuple[str, ...]
    host_oses: tuple[str, ...]
    permission: str
    collection_target: str
    gates: tuple[str, ...]


SYNC_CAPABILITIES: tuple[SyncCapabilitySpec, ...] = (
    SyncCapabilitySpec(
        capability_id="fleet-version",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/version",
        sync_modes=("snapshot", "incremental"),
        editions=("free", "premium"),
        host_oses=("any",),
        permission="observer",
        collection_target=USER_DATA_COLLECTION,
        gates=("phase1-passive-gate", "version:4.62.0"),
    ),
    SyncCapabilitySpec(
        capability_id="fleet-me",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/me",
        sync_modes=("snapshot", "incremental"),
        editions=("free", "premium"),
        host_oses=("any",),
        permission="observer",
        collection_target=USER_DATA_COLLECTION,
        gates=("phase1-passive-gate", "api-only-observer"),
    ),
    SyncCapabilitySpec(
        capability_id="fleet-hosts-snapshot",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/hosts",
        sync_modes=("snapshot",),
        editions=("free", "premium"),
        host_oses=("linux", "macos", "windows"),
        permission="observer",
        collection_target=USER_DATA_COLLECTION,
        gates=("phase1-passive-gate", "stage-before-checkpoint", "explicit-removals-only"),
    ),
    SyncCapabilitySpec(
        capability_id="fleet-hosts-incremental",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/hosts",
        sync_modes=("incremental",),
        editions=("free", "premium"),
        host_oses=("linux", "macos", "windows"),
        permission="observer",
        collection_target=USER_DATA_COLLECTION,
        gates=("phase1-passive-gate", "checkpointed-cursor", "explicit-removals-only"),
    ),
    SyncCapabilitySpec(
        capability_id="fleet-hosts-team-sync",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/hosts?team_id={team_id}",
        sync_modes=("snapshot", "incremental"),
        editions=("premium",),
        host_oses=("linux", "macos", "windows"),
        permission="observer",
        collection_target=USER_DATA_COLLECTION,
        gates=("edition:premium", "team-scope"),
    ),
    SyncCapabilitySpec(
        capability_id="fleet-software-versions-sync",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/software/versions",
        sync_modes=("snapshot", "incremental"),
        editions=("free", "premium"),
        host_oses=("any",),
        permission="observer",
        collection_target=SOFTWARE_CATALOG_COLLECTION,
        gates=("phase1-passive-gate", "software-catalog-only"),
    ),
    SyncCapabilitySpec(
        capability_id="fleet-host-mdm-sync",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/hosts/{id}/mdm",
        sync_modes=("snapshot",),
        editions=("free", "premium"),
        host_oses=("macos", "windows"),
        permission="observer",
        collection_target=USER_DATA_COLLECTION,
        gates=("os:macos", "os:windows", "mdm-required"),
    ),
    SyncCapabilitySpec(
        capability_id="osquery-recorded-snapshot",
        method_or_mode="recorded_snapshot",
        path_pattern="osquery://snapshot/{table}",
        sync_modes=("recorded-osquery",),
        editions=("free", "premium"),
        host_oses=("linux", "macos", "windows"),
        permission="unprivileged",
        collection_target=USER_DATA_COLLECTION,
        gates=("osquery:5.14.1", "allowlisted-tables-only"),
    ),
)

_CAPABILITY_BY_ID = {spec.capability_id: spec for spec in SYNC_CAPABILITIES}


def capabilities() -> dict[str, Any]:
    """Return the versioned capability and boundary contract for Fleet synchronization."""
    return {
        "schema_version": SCHEMA_VERSION,
        "fleet_pin": FLEET_PIN,
        "osquery_pin": OSQUERY_PIN,
        "phase": 2,
        "requires_phase1_passive_gate": True,
        "removal_policy": REMOVAL_POLICY,
        "allow_implicit_pruning": ALLOW_IMPLICIT_PRUNING,
        "stage_before_checkpoint_advance": STAGE_BEFORE_CHECKPOINT_ADVANCE,
        "protect_current_reads_during_partial_sync": PROTECT_CURRENT_READS_DURING_PARTIAL_SYNC,
        "read_only": True,
        "allow_writes": False,
        "follow_redirects": False,
        "supported_editions": sorted(ALLOWED_EDITIONS),
        "supported_host_oses": sorted(KNOWN_HOST_OSES),
        "allowed_roles": sorted(ALLOWED_READ_ONLY_ROLES),
        "sync_modes": sorted(SYNC_MODES),
        "capability_ids": [spec.capability_id for spec in SYNC_CAPABILITIES],
    }


def render_capability_table() -> str:
    """Render the deterministic Markdown capability matrix for documentation."""
    lines = [
        "| id | method / mode | path pattern | sync modes | editions | host OS | permission | collection | gates |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for spec in SYNC_CAPABILITIES:
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{spec.capability_id}`",
                    f"`{spec.method_or_mode}`",
                    f"`{spec.path_pattern}`",
                    ", ".join(spec.sync_modes),
                    ", ".join(spec.editions),
                    ", ".join(spec.host_oses),
                    spec.permission,
                    f"`{spec.collection_target}`",
                    ", ".join(spec.gates),
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def redact_text(value: str, secrets: Sequence[str] = ()) -> str:
    """Scrub bearer tokens, secret assignments, serials, and explicit secret literals."""
    redacted, _ = wp03_policy.redact_text(value, secrets)
    return redacted


def sanitize_value(
    value: Any,
    *,
    secrets: Sequence[str] = (),
    redacted_out: set[str] | None = None,
) -> Any:
    """Recursively strip restricted/PII/credential fields and scrub string values."""
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str.lower() in SENSITIVE_FIELD_NAMES:
                if redacted_out is not None:
                    redacted_out.add(key_str)
                continue
            cleaned[key_str] = sanitize_value(
                item,
                secrets=secrets,
                redacted_out=redacted_out,
            )
        return cleaned
    if isinstance(value, list):
        return [
            sanitize_value(item, secrets=secrets, redacted_out=redacted_out)
            for item in value
        ]
    if isinstance(value, str):
        return redact_text(value, secrets)
    return value


def parse_rfc3339_utc(value: Any) -> datetime | None:
    """Parse an RFC 3339 timestamp with explicit timezone offset into UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def normalize_rfc3339_utc(value: Any) -> str | None:
    """Normalize an RFC 3339 timestamp to canonical ``Z`` UTC form."""
    parsed = parse_rfc3339_utc(value)
    if parsed is None:
        return None
    return parsed.isoformat().replace("+00:00", "Z")


def is_valid_uuid(value: Any) -> bool:
    """Return True if value is a canonical lowercase UUID string."""
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def validate_prewire_config(
    config: Mapping[str, Any],
    credentials: Mapping[str, Any],
    *,
    sync_mode: str,
) -> None:
    """Fail closed on Phase 1 gate, consent, tenant/org scope, HTTPS/TLS, and bounds."""
    if config.get("allow_implicit_pruning") is True:
        raise wp03_policy.PrewireBoundaryError(
            "implicit pruning is prohibited; only explicit removals are permitted",
            disposition=REJECTED_INVALID_REQUEST,
        )
    if config.get("stage_before_checkpoint_advance") is False:
        raise wp03_policy.PrewireBoundaryError(
            "stage_before_checkpoint_advance must remain true",
            disposition=REJECTED_INVALID_REQUEST,
        )
    if config.get("protect_current_reads") is False:
        raise wp03_policy.PrewireBoundaryError(
            "protect_current_reads must remain true",
            disposition=REJECTED_INVALID_REQUEST,
        )
    if config.get("passive_inventory_gate_passed") is not True:
        raise wp03_policy.PrewireBoundaryError(
            "Phase 1 passive inventory gate has not passed",
            disposition=REJECTED_GATE_NOT_MET,
        )
    if config.get("tenant_approved") is not True:
        raise wp03_policy.PrewireBoundaryError(
            "tenant approval is required before Phase 2 Fleet synchronization",
            disposition=REJECTED_NOT_APPROVED,
        )
    consent_purpose = config.get("consent_purpose")
    if consent_purpose != "passive_discovery":
        raise wp03_policy.PrewireBoundaryError(
            f"consent_purpose must be 'passive_discovery' (got {consent_purpose!r})",
            disposition=REJECTED_NOT_APPROVED,
        )
    if not is_valid_uuid(config.get("tenant_id")):
        raise TenantIsolationError(
            "valid lowercase UUID tenant_id is required",
            disposition=REJECTED_TENANT_MISMATCH,
        )
    org_id = config.get("org_id")
    if not isinstance(org_id, str) or not org_id.strip():
        raise wp03_policy.ScopeMismatchError(
            "org_id is required for tenant-scoped Fleet synchronization",
            disposition=REJECTED_ORG_SCOPE,
        )
    if not is_valid_uuid(config.get("source_id")):
        raise wp03_policy.PrewireBoundaryError(
            "valid lowercase UUID source_id is required",
            disposition=REJECTED_INVALID_REQUEST,
        )
    if not is_valid_uuid(config.get("consent_event_id")):
        raise wp03_policy.PrewireBoundaryError(
            "valid lowercase UUID consent_event_id is required",
            disposition=REJECTED_NOT_APPROVED,
        )
    if parse_rfc3339_utc(config.get("ingested_at")) is None:
        raise wp03_policy.PrewireBoundaryError(
            "valid RFC 3339 ingested_at timestamp is required",
            disposition=REJECTED_INVALID_REQUEST,
        )
    if sync_mode not in SYNC_MODES:
        raise wp03_policy.PrewireBoundaryError(
            f"unsupported sync mode {sync_mode!r}",
            disposition=REJECTED_INVALID_REQUEST,
        )
    host_os = config.get("host_os", "linux")
    if host_os in UNSUPPORTED_MOBILE_OSES or host_os not in KNOWN_HOST_OSES:
        raise UnsupportedOsError(
            f"host_os {host_os!r} is not a verified Fleet/osquery desktop/server OS",
            disposition=UNSUPPORTED_FOR_OS,
        )

    if sync_mode != "recorded-osquery":
        op_cfg = wp03_policy.OperatorConfig(
            tenant_id=str(config.get("tenant_id", "")),
            org_id=str(config.get("org_id", "")),
            base_url=str(config.get("base_url", "")),
            tenant_approved=bool(config.get("tenant_approved", False)),
            passive_inventory_gate_passed=bool(config.get("passive_inventory_gate_passed", False)),
            operator_dns_resolved=bool(config.get("operator_dns_resolved", False)),
            tls_verify=bool(config.get("tls_verify", False)),
            expected_edition=config.get("expected_edition"),
            allowed_team_ids=tuple(config.get("allowed_team_ids") or ()),
            max_retries=config.get("max_retries", DEFAULT_MAX_RETRIES),
            per_page=config.get("per_page", DEFAULT_PER_PAGE),
            max_pages=config.get("max_pages", DEFAULT_MAX_PAGES),
            max_records=config.get("max_records", DEFAULT_MAX_RECORDS),
        )
        cfg_decision = wp03_policy.validate_operator_config(op_cfg)
        if not cfg_decision.allowed:
            raise wp03_policy.PrewireBoundaryError(
                cfg_decision.detail,
                disposition=cfg_decision.disposition,
            )
        cred_decision = wp03_policy.validate_credentials(credentials.get("token"))
        if not cred_decision.allowed:
            raise wp03_policy.PrewireBoundaryError(
                cred_decision.detail,
                disposition=cred_decision.disposition,
            )

    per_page = config.get("per_page", DEFAULT_PER_PAGE)
    max_pages = config.get("max_pages", DEFAULT_MAX_PAGES)
    max_retries = config.get("max_retries", DEFAULT_MAX_RETRIES)
    max_records = config.get("max_records", DEFAULT_MAX_RECORDS)
    if not isinstance(per_page, int) or isinstance(per_page, bool) or not (1 <= per_page <= MAX_PER_PAGE):
        raise wp03_policy.PrewireBoundaryError(
            f"per_page must be between 1 and {MAX_PER_PAGE}",
            disposition=REJECTED_INVALID_REQUEST,
        )
    if not isinstance(max_pages, int) or isinstance(max_pages, bool) or not (1 <= max_pages <= MAX_PAGES_CEILING):
        raise wp03_policy.PrewireBoundaryError(
            f"max_pages must be between 1 and {MAX_PAGES_CEILING}",
            disposition=REJECTED_INVALID_REQUEST,
        )
    if not isinstance(max_retries, int) or isinstance(max_retries, bool) or not (0 <= max_retries <= MAX_RETRIES_CEILING):
        raise wp03_policy.PrewireBoundaryError(
            f"max_retries must be between 0 and {MAX_RETRIES_CEILING}",
            disposition=REJECTED_INVALID_REQUEST,
        )
    if not isinstance(max_records, int) or isinstance(max_records, bool) or not (1 <= max_records <= MAX_RECORDS_CEILING):
        raise wp03_policy.PrewireBoundaryError(
            f"max_records must be between 1 and {MAX_RECORDS_CEILING}",
            disposition=REJECTED_INVALID_REQUEST,
        )


def validate_operation_capability(
    *,
    method: str,
    path: str,
    query: Mapping[str, Any],
    edition: str,
    host_os: str,
) -> SyncCapabilitySpec:
    """Enforce read-only GET, zero writes, edition, and OS gates on sync requests."""
    normalized_method = method.upper()
    if normalized_method != "GET":
        raise wp03_policy.PrewireBoundaryError(
            f"prohibited non-GET Fleet method {normalized_method!r}",
            disposition=PROHIBITED_WRITE,
            operation=f"{normalized_method} {path}",
        )
    if any(frag in path for frag in wp03_policy.PROHIBITED_PATH_FRAGMENTS) or any(
        rx.fullmatch(path) for rx in wp03_policy.PROHIBITED_PATH_REGEXES
    ):
        raise wp03_policy.PrewireBoundaryError(
            f"prohibited write/enroll/live-query path {path!r}",
            disposition=PROHIBITED_WRITE,
            operation=f"{normalized_method} {path}",
        )
    if path == "/api/v1/fleet/hosts":
        if "team_id" in query and query.get("team_id") is not None:
            spec = _CAPABILITY_BY_ID["fleet-hosts-team-sync"]
        else:
            spec = _CAPABILITY_BY_ID["fleet-hosts-snapshot"]
    elif path == "/api/v1/fleet/software/versions":
        spec = _CAPABILITY_BY_ID["fleet-software-versions-sync"]
    elif path.startswith("/api/v1/fleet/hosts/") and path.endswith("/mdm"):
        spec = _CAPABILITY_BY_ID["fleet-host-mdm-sync"]
    elif path == "/api/v1/fleet/version":
        spec = _CAPABILITY_BY_ID["fleet-version"]
    elif path == "/api/v1/fleet/me":
        spec = _CAPABILITY_BY_ID["fleet-me"]
    else:
        raise wp03_policy.PrewireBoundaryError(
            f"unapproved Fleet sync path {path!r}",
            disposition=PROHIBITED_WRITE if "write" in path or "query" in path else REJECTED_INVALID_REQUEST,
            operation=f"{normalized_method} {path}",
        )

    if edition not in spec.editions:
        raise wp03_policy.EditionGatedError(
            f"capability {spec.capability_id} requires edition {spec.editions}, got {edition!r}",
            disposition=REJECTED_EDITION_GATED,
            operation=f"{normalized_method} {path}",
        )
    if "any" not in spec.host_oses and host_os not in spec.host_oses:
        raise UnsupportedOsError(
            f"capability {spec.capability_id} is unsupported on host_os {host_os!r}",
            disposition=UNSUPPORTED_FOR_OS,
            operation=f"{normalized_method} {path}",
        )
    return spec


def validate_handshake_responses(
    *,
    config: Mapping[str, Any],
    version_resp: Mapping[str, Any],
    me_resp: Mapping[str, Any],
    secrets: Sequence[str],
) -> tuple[str, str]:
    """Verify pinned Fleet 4.62.0 version, edition, API-only Observer role, and tenant/org/team scope."""
    for label, resp in (("/api/v1/fleet/version", version_resp), ("/api/v1/fleet/me", me_resp)):
        status = resp.get("status")
        if status in REDIRECT_STATUS_CODES or resp.get("fault") == "redirect":
            raise wp03_policy.RedirectProhibitedError(
                f"redirect prohibited on {label}",
                status_code=status if isinstance(status, int) else None,
                operation=f"GET {label}",
            )
        if status == 401:
            raise wp03_policy.AuthError(
                f"authentication rejected on {label}",
                status_code=401,
                operation=f"GET {label}",
            )
        if status == 403:
            raise wp03_policy.ForbiddenError(
                f"permission denied on {label}",
                status_code=403,
                operation=f"GET {label}",
            )
        if status != 200 or not isinstance(resp.get("body"), Mapping):
            raise wp03_policy.FleetApiError(
                f"unexpected handshake status {status!r} on {label}",
                disposition=REJECTED_UNEXPECTED_RESULT,
                status_code=status if isinstance(status, int) else None,
                operation=f"GET {label}",
            )

    vbody = version_resp["body"]
    server_version = vbody.get("version")
    edition = vbody.get("edition")
    if server_version != FLEET_VERSION:
        raise VersionGateError(
            f"Fleet version {server_version!r} outside verified pin {FLEET_VERSION!r}",
            disposition=NOT_YET_VERIFIED,
            operation="GET /api/v1/fleet/version",
        )
    if edition not in ALLOWED_EDITIONS:
        raise VersionGateError(
            f"Fleet edition {edition!r} is not recognized",
            disposition=NOT_YET_VERIFIED,
            operation="GET /api/v1/fleet/version",
        )
    expected_edition = config.get("expected_edition")
    if expected_edition and expected_edition != edition:
        raise wp03_policy.EditionGatedError(
            f"expected Fleet edition {expected_edition!r}, got {edition!r}",
            disposition=REJECTED_EDITION_GATED,
            operation="GET /api/v1/fleet/version",
        )

    mbody = me_resp["body"]
    resp_tenant = mbody.get("tenant_id")
    if resp_tenant is not None and resp_tenant != config.get("tenant_id"):
        raise TenantIsolationError(
            "tenant_id mismatch on /api/v1/fleet/me",
            disposition=REJECTED_TENANT_MISMATCH,
            operation="GET /api/v1/fleet/me",
        )
    resp_org = mbody.get("org_id")
    if resp_org is not None and resp_org != config.get("org_id"):
        raise wp03_policy.ScopeMismatchError(
            "org_id mismatch on /api/v1/fleet/me",
            disposition=REJECTED_ORG_SCOPE,
            operation="GET /api/v1/fleet/me",
        )

    user = mbody.get("user")
    if not isinstance(user, Mapping):
        raise wp03_policy.PrewireBoundaryError(
            "missing user object in /api/v1/fleet/me",
            disposition=REJECTED_NON_READONLY_IDENTITY,
            operation="GET /api/v1/fleet/me",
        )
    if user.get("api_only") is not True:
        raise wp03_policy.PrewireBoundaryError(
            "Fleet sync identity must have api_only=true",
            disposition=REJECTED_NON_READONLY_IDENTITY,
            operation="GET /api/v1/fleet/me",
        )
    global_role = user.get("global_role")
    teams = user.get("teams") if isinstance(user.get("teams"), list) else []
    team_roles = {t.get("role") for t in teams if isinstance(t, Mapping)}
    effective_roles = ({global_role} if global_role is not None else set()) | team_roles
    if not effective_roles or not effective_roles.issubset(ALLOWED_READ_ONLY_ROLES):
        raise wp03_policy.PrewireBoundaryError(
            f"non-readonly role detected in /api/v1/fleet/me: {redact_text(str(sorted(r for r in effective_roles if r)), secrets)}",
            disposition=REJECTED_NON_READONLY_IDENTITY,
            operation="GET /api/v1/fleet/me",
        )

    allowed_teams = config.get("allowed_team_ids")
    if allowed_teams is not None and teams:
        user_team_ids = {t.get("id") for t in teams if isinstance(t, Mapping) and "id" in t}
        if not set(allowed_teams).issubset(user_team_ids):
            raise wp03_policy.ScopeMismatchError(
                "configured allowed_team_ids exceed /me team scope",
                disposition=REJECTED_ORG_SCOPE,
                operation="GET /api/v1/fleet/me",
            )

    return server_version, edition
