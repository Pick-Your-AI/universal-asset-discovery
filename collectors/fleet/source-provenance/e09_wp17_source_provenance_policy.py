"""Policy, endpoint classes, credential/PII redaction, and revision guards for Fleet/osquery source provenance.

Stdlib only (Python 3.12+). Phase 2 passive inventory provenance collector
operating strictly after the Phase 1 passive inventory gate. Executes zero
network, socket, filesystem scan, privilege elevation, or osquery runtime
operations.

Pinned upstream references (no upstream source vendored):
- Fleet: ``fleet-v4.62.0`` (``0105dc68e6d702a911db54f99206d0dfff8f0d3f``)
- osquery: ``5.14.1``
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import importlib.util
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, urlparse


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
wp15_policy = _load_sibling(
    "e09_wp15_query_result_normalization_policy",
    _ROOT / "collectors/fleet/query-result-normalization/e09_wp15_query_result_normalization_policy.py",
)

SCHEMA_VERSION = "1.0.0"
ENVELOPE_SCHEMA_VERSION = wp15_policy.ENVELOPE_SCHEMA_VERSION
FLEET_PIN = wp15_policy.FLEET_PIN
FLEET_VERSION = wp15_policy.FLEET_VERSION
FLEET_COMMIT = wp15_policy.FLEET_COMMIT
FLEET_DOCS_URL = wp15_policy.FLEET_DOCS_URL
OSQUERY_PIN = wp15_policy.OSQUERY_PIN
OSQUERY_SCHEMA_URL = wp15_policy.OSQUERY_SCHEMA_URL
COLLECTOR_VERSION = "uad-fleet-source-provenance/1.0.0"

UPSTREAM_LICENSE_EXPRESSION = wp15_policy.UPSTREAM_LICENSE_EXPRESSION
SELECTED_LICENSE_ROUTE = None
VENDORS_UPSTREAM_SOURCE = False

COLLECTION_TARGET = wp15_policy.COLLECTION_TARGET
CATALOG_WRITES_ALLOWED = wp15_policy.CATALOG_WRITES_ALLOWED

INT64_MIN = wp15_policy.INT64_MIN
INT64_MAX = wp15_policy.INT64_MAX
UINT64_MAX = wp15_policy.UINT64_MAX
MAX_RAW_REF_BYTES = 16777216
MAX_SOURCE_RECORD_ID_LEN = wp15_policy.MAX_SOURCE_RECORD_ID_LEN
DEFAULT_MAX_STALENESS_SECONDS = wp15_policy.DEFAULT_MAX_STALENESS_SECONDS

SOURCE_KINDS = wp15_policy.SOURCE_KINDS
KNOWN_RUNTIME_OSES = wp15_policy.KNOWN_RUNTIME_OSES
UNSUPPORTED_MOBILE_OSES = wp15_policy.UNSUPPORTED_MOBILE_OSES
FLEET_EDITIONS = wp15_policy.FLEET_EDITIONS
ALLOWED_READ_ONLY_ROLES = wp15_policy.ALLOWED_READ_ONLY_ROLES
REDIRECT_STATUS_CODES = wp15_policy.REDIRECT_STATUS_CODES

# Dispositions
ACCEPTED = wp15_policy.ACCEPTED
ACCEPTED_PARTIAL = wp15_policy.ACCEPTED_PARTIAL
ACCEPTED_EMPTY = wp15_policy.ACCEPTED_EMPTY
QUARANTINED = wp15_policy.QUARANTINED
REJECTED_GATE_NOT_MET = wp15_policy.REJECTED_GATE_NOT_MET
REJECTED_NOT_APPROVED = wp15_policy.REJECTED_NOT_APPROVED
REJECTED_TENANT_MISMATCH = wp15_policy.REJECTED_TENANT_MISMATCH
REJECTED_ORG_SCOPE = wp15_policy.REJECTED_ORG_SCOPE
REJECTED_AUTH = wp15_policy.REJECTED_AUTH
REJECTED_PERMISSION = wp15_policy.REJECTED_PERMISSION
REJECTED_NON_READONLY_IDENTITY = wp15_policy.REJECTED_NON_READONLY_IDENTITY
REJECTED_EDITION_GATED = wp15_policy.REJECTED_EDITION_GATED
REJECTED_REDIRECT = wp15_policy.REJECTED_REDIRECT
PROHIBITED_WRITE = wp15_policy.PROHIBITED_WRITE
UNSUPPORTED_FOR_OS = wp15_policy.UNSUPPORTED_FOR_OS
NOT_YET_VERIFIED = wp15_policy.NOT_YET_VERIFIED
OS_PERMISSION_LIMITED = wp15_policy.OS_PERMISSION_LIMITED
VERSION_GATED = wp15_policy.VERSION_GATED
REJECTED_QUERY_SHAPE = wp15_policy.REJECTED_QUERY_SHAPE
REJECTED_RESTRICTED_COLUMN = wp15_policy.REJECTED_RESTRICTED_COLUMN
REJECTED_ENDPOINT_CLASS_MISMATCH = "rejected_endpoint_class_mismatch"
REJECTED_UNKNOWN_ENDPOINT_CLASS = "rejected_unknown_endpoint_class"
RETRYABLE_RATE_LIMITED = wp15_policy.RETRYABLE_RATE_LIMITED
RETRYABLE_UPSTREAM_ERROR = wp15_policy.RETRYABLE_UPSTREAM_ERROR

DISPOSITIONS = frozenset(
    set(wp15_policy.DISPOSITIONS)
    | {
        REJECTED_ENDPOINT_CLASS_MISMATCH,
        REJECTED_UNKNOWN_ENDPOINT_CLASS,
    }
)

# Quarantine reasons (WP15 base + WP17 provenance/revision/hash reasons)
REASON_INVALID_JSON = wp15_policy.REASON_INVALID_JSON
REASON_DUPLICATE_FIELD_CONFLICT = wp15_policy.REASON_DUPLICATE_FIELD_CONFLICT
REASON_INVALID_TYPE = wp15_policy.REASON_INVALID_TYPE
REASON_PRECISION_LOSS_64BIT = wp15_policy.REASON_PRECISION_LOSS_64BIT
REASON_OUT_OF_RANGE_64BIT = wp15_policy.REASON_OUT_OF_RANGE_64BIT
REASON_INVALID_TIMESTAMP = wp15_policy.REASON_INVALID_TIMESTAMP
REASON_INVALID_CLOCK_COHERENCE = wp15_policy.REASON_INVALID_CLOCK_COHERENCE
REASON_INVALID_UNIT = wp15_policy.REASON_INVALID_UNIT
REASON_STALE_RESULT = wp15_policy.REASON_STALE_RESULT
REASON_UNRESOLVED_DEVICE_BINDING = wp15_policy.REASON_UNRESOLVED_DEVICE_BINDING
REASON_UNSUPPORTED_CONTRACT_VERSION = wp15_policy.REASON_UNSUPPORTED_CONTRACT_VERSION
REASON_EMPTY_ALLOWLIST_PROJECTION = wp15_policy.REASON_EMPTY_ALLOWLIST_PROJECTION
REASON_QUERY_REVISION_MISMATCH = "query_revision_mismatch"
REASON_PACK_REVISION_MISMATCH = "pack_revision_mismatch"
REASON_MISSING_QUERY_REVISION = "missing_query_revision"
REASON_CONTENT_HASH_MISMATCH = "content_hash_mismatch"
REASON_RESPONSE_CREDENTIAL_EXPOSURE = "response_credential_exposure"

QUARANTINE_REASONS = frozenset(
    set(wp15_policy.QUARANTINE_REASONS)
    | {
        REASON_QUERY_REVISION_MISMATCH,
        REASON_PACK_REVISION_MISMATCH,
        REASON_MISSING_QUERY_REVISION,
        REASON_CONTENT_HASH_MISMATCH,
        REASON_RESPONSE_CREDENTIAL_EXPOSURE,
    }
)

REQUIRED_TAGS = frozenset(
    {
        "allowed",
        "endpoint-class",
        "server-agent-version",
        "pack-query-revision",
        "mismatched-query-revision",
        "mismatched-pack-revision",
        "missing-query-revision",
        "redacted-credentials-pii",
        "sanitized-payload-ref",
        "content-hash",
        "field-backreference",
        "unknown-timestamp-explicit",
        "carried-source-time",
        "invalid-time",
        "unresolved-device",
        "phase1-gate",
        "edition-gate",
        "version-gate",
        "os-gate",
        "prohibited-write",
        "endpoint-class-mismatch",
    }
)

# Credentials and raw PII that must never be stored in sanitized payloads,
# envelopes, provenance records, quarantine records, or error messages.
CREDENTIAL_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-fleet-token",
        "x-enroll-secret",
    }
)

CREDENTIAL_FIELDS = frozenset(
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
        "password",
        "passwd",
        "pwd",
        "private_key",
        "ssh_key",
        "ssh_keys",
        "cookie",
        "set_cookie",
        "session_key",
    }
)

RAW_PII_FIELDS = frozenset(
    set(wp15_policy.RESTRICTED_COLUMNS)
    | {
        "email",
        "user_email",
        "phone",
        "full_name",
        "display_name",
        "serial",
        "serial_number",
        "public_ip",
        "local_ip",
        "last_ip",
        "mac_address",
        "uuid_raw_pii",
    }
)

REDACTED_FIELD_NAMES = frozenset(CREDENTIAL_FIELDS | RAW_PII_FIELDS)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}"),
    re.compile(r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"),
)

_TEXT_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TEXT_KV_SECRET_RE = re.compile(
    r"(?i)\b(authorization|bearer|token|api_token|access_token|refresh_token|api_key|apikey|"
    r"secret|client_secret|enroll_secret|node_key|password|passwd|pwd|cookie|set-cookie)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)

_HOST_DETAIL_PATH_RE = re.compile(r"^/api/v1/fleet/hosts/(?P<id>[0-9]+)$")
_QUERY_REPORT_PATH_RE = re.compile(r"^/api/v1/fleet/queries/(?P<id>[0-9]+)/report$")
_LABEL_HOSTS_PATH_RE = re.compile(r"^/api/v1/fleet/labels/(?P<id>[0-9]+)/hosts$")
_SEMVER_OR_REV_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class EndpointClassSpec:
    endpoint_class: str
    source_kind: str
    method_or_mode: str
    path_pattern: str
    editions: frozenset[str]
    oses: frozenset[str]
    permission: str
    requires_query_revision: bool
    requires_pack_revision: bool
    description: str


ENDPOINT_CLASSES: dict[str, EndpointClassSpec] = {
    "fleet_version": EndpointClassSpec(
        endpoint_class="fleet_version",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/version",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=False,
        requires_pack_revision=False,
        description="Server version and edition handshake",
    ),
    "fleet_me": EndpointClassSpec(
        endpoint_class="fleet_me",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/me",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=False,
        requires_pack_revision=False,
        description="Read-only API token role and tenant/org verification",
    ),
    "fleet_hosts_list": EndpointClassSpec(
        endpoint_class="fleet_hosts_list",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/hosts",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=False,
        requires_pack_revision=False,
        description="Paginated host inventory summary",
    ),
    "fleet_host_detail": EndpointClassSpec(
        endpoint_class="fleet_host_detail",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/hosts/{id}",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=False,
        requires_pack_revision=False,
        description="Single-host summary and osquery agent version",
    ),
    "fleet_query_report": EndpointClassSpec(
        endpoint_class="fleet_query_report",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/queries/{id}/report",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=True,
        requires_pack_revision=False,
        description="Stored query report rows bound to pack/query revision",
    ),
    "fleet_software_titles": EndpointClassSpec(
        endpoint_class="fleet_software_titles",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/software/titles",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=False,
        requires_pack_revision=False,
        description="Catalog-neutral Fleet software title summary",
    ),
    "fleet_software_versions": EndpointClassSpec(
        endpoint_class="fleet_software_versions",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/software/versions",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=False,
        requires_pack_revision=False,
        description="Fleet software version inventory summary",
    ),
    "fleet_teams_list": EndpointClassSpec(
        endpoint_class="fleet_teams_list",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/teams",
        editions=frozenset({"premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=False,
        requires_pack_revision=False,
        description="Premium team inventory metadata",
    ),
    "fleet_labels_hosts": EndpointClassSpec(
        endpoint_class="fleet_labels_hosts",
        source_kind="mock-fleet-rest",
        method_or_mode="GET",
        path_pattern="/api/v1/fleet/labels/{id}/hosts",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=False,
        requires_pack_revision=False,
        description="Hosts assigned to an approved read-only label",
    ),
    "osquery_scheduled_pack_query": EndpointClassSpec(
        endpoint_class="osquery_scheduled_pack_query",
        source_kind="recorded-osquery",
        method_or_mode="scheduled_pack",
        path_pattern="osquery://pack/{pack_name}/{query_name}",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        requires_query_revision=True,
        requires_pack_revision=True,
        description="Recorded scheduled osquery pack query result",
    ),
    "osquery_snapshot_query": EndpointClassSpec(
        endpoint_class="osquery_snapshot_query",
        source_kind="recorded-osquery",
        method_or_mode="snapshot",
        path_pattern="osquery://snapshot/{query_name}",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="unprivileged",
        requires_query_revision=True,
        requires_pack_revision=False,
        description="Recorded snapshot osquery result",
    ),
    "osquery_distributed_read_only": EndpointClassSpec(
        endpoint_class="osquery_distributed_read_only",
        source_kind="recorded-osquery",
        method_or_mode="distributed_read_only",
        path_pattern="osquery://distributed/{query_name}",
        editions=frozenset({"free", "premium"}),
        oses=frozenset({"linux", "macos", "windows"}),
        permission="observer",
        requires_query_revision=True,
        requires_pack_revision=False,
        description="Recorded read-only distributed osquery result",
    ),
}


def is_valid_uuid(value: Any) -> bool:
    return wp15_policy.is_valid_uuid(value)


def is_redacted_field_name(name: str) -> bool:
    return name.strip().lower() in REDACTED_FIELD_NAMES


def contains_credential_value(value: Any) -> bool:
    """Return True if a retained scalar string carries credential material."""
    if not isinstance(value, str):
        return False
    return any(rx.search(value) for rx in _SECRET_VALUE_PATTERNS)


def scrub_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub secret tokens, credential assignments, and emails from log/detail text."""
    out = text
    for secret in extra_secrets:
        if isinstance(secret, str) and secret:
            out = out.replace(secret, "[REDACTED]")
    out = _TEXT_KV_SECRET_RE.sub(r"\1\2[REDACTED]", out)
    out = _TEXT_EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    for rx in _SECRET_VALUE_PATTERNS:
        out = rx.sub("[REDACTED]", out)
    return out


def payload_has_forbidden_keys(obj: Any) -> str | None:
    """Recursively verify a sanitized payload object contains zero credential/PII keys."""
    if isinstance(obj, Mapping):
        for key, val in obj.items():
            key_str = str(key)
            if is_redacted_field_name(key_str):
                return key_str
            nested = payload_has_forbidden_keys(val)
            if nested is not None:
                return nested
            if isinstance(val, str) and contains_credential_value(val):
                return key_str
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            nested = payload_has_forbidden_keys(item)
            if nested is not None:
                return nested
    return None


def classify_fleet_endpoint(
    method: str,
    path: str,
    query: Mapping[str, Any] | None,
    *,
    fleet_version: str,
    fleet_edition: str,
    declared_endpoint_class: str | None = None,
) -> tuple[str | None, str, str]:
    """Classify a Fleet REST request into an approved endpoint class or fail closed."""
    disp, detail = wp15_policy.evaluate_fleet_endpoint(
        method,
        path,
        query,
        fleet_version=fleet_version,
        fleet_edition=fleet_edition,
    )
    if disp != ACCEPTED:
        return None, disp, detail

    parsed = urlparse(path)
    norm_path = parsed.path.rstrip("/") or "/"
    resolved: str | None = None
    if norm_path == "/api/v1/fleet/version":
        resolved = "fleet_version"
    elif norm_path == "/api/v1/fleet/me":
        resolved = "fleet_me"
    elif norm_path == "/api/v1/fleet/hosts":
        resolved = "fleet_hosts_list"
    elif _HOST_DETAIL_PATH_RE.fullmatch(norm_path):
        resolved = "fleet_host_detail"
    elif _QUERY_REPORT_PATH_RE.fullmatch(norm_path):
        resolved = "fleet_query_report"
    elif norm_path == "/api/v1/fleet/software/titles":
        resolved = "fleet_software_titles"
    elif norm_path == "/api/v1/fleet/software/versions":
        resolved = "fleet_software_versions"
    elif norm_path == "/api/v1/fleet/teams":
        resolved = "fleet_teams_list"
    elif _LABEL_HOSTS_PATH_RE.fullmatch(norm_path):
        resolved = "fleet_labels_hosts"

    if resolved is None:
        return None, REJECTED_QUERY_SHAPE, f"endpoint {norm_path!r} is outside read-only allowlist"

    if declared_endpoint_class is not None:
        if declared_endpoint_class not in ENDPOINT_CLASSES:
            return (
                None,
                REJECTED_UNKNOWN_ENDPOINT_CLASS,
                f"unknown endpoint_class {declared_endpoint_class!r}",
            )
        if declared_endpoint_class != resolved:
            return (
                None,
                REJECTED_ENDPOINT_CLASS_MISMATCH,
                f"declared endpoint_class {declared_endpoint_class!r} != resolved {resolved!r}",
            )

    has_team_query = bool(query and "team_id" in query) or any(
        k == "team_id" for k, _ in parse_qsl(parsed.query)
    )
    spec = ENDPOINT_CLASSES[resolved]
    if fleet_edition not in spec.editions or (has_team_query and fleet_edition != "premium"):
        return None, REJECTED_EDITION_GATED, f"{resolved} requires Fleet Premium"

    return resolved, ACCEPTED, "ok"


def classify_osquery_endpoint(
    mode: str | None,
    *,
    declared_endpoint_class: str | None = None,
) -> tuple[str | None, str, str]:
    """Classify a recorded osquery mode into an approved endpoint class."""
    mode_norm = (mode or "scheduled_pack").strip().lower()
    mode_map = {
        "scheduled_pack": "osquery_scheduled_pack_query",
        "snapshot": "osquery_snapshot_query",
        "distributed_read_only": "osquery_distributed_read_only",
    }
    resolved = mode_map.get(mode_norm)
    if resolved is None:
        return None, REJECTED_UNKNOWN_ENDPOINT_CLASS, f"unknown recorded osquery mode {mode!r}"

    if declared_endpoint_class is not None:
        if declared_endpoint_class not in ENDPOINT_CLASSES:
            return (
                None,
                REJECTED_UNKNOWN_ENDPOINT_CLASS,
                f"unknown endpoint_class {declared_endpoint_class!r}",
            )
        if declared_endpoint_class != resolved:
            return (
                None,
                REJECTED_ENDPOINT_CLASS_MISMATCH,
                f"declared endpoint_class {declared_endpoint_class!r} != resolved {resolved!r}",
            )

    return resolved, ACCEPTED, "ok"


def validate_revision_token(value: Any) -> bool:
    return isinstance(value, str) and bool(_SEMVER_OR_REV_RE.fullmatch(value.strip()))


def validate_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.fullmatch(value.strip()))


def capabilities() -> dict[str, Any]:
    base = wp15_policy.capabilities()
    return {
        **base,
        "collector_version": COLLECTOR_VERSION,
        "raw_evidence_mode": "sanitized_raw_ref",
        "stores_response_credentials": False,
        "stores_raw_pii": False,
        "endpoint_classes": sorted(ENDPOINT_CLASSES),
        "max_raw_ref_bytes": MAX_RAW_REF_BYTES,
    }


def render_endpoint_class_table() -> str:
    lines = [
        "| endpoint class | source kind | method / mode | path pattern | editions | permission | revision gates |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in sorted(ENDPOINT_CLASSES):
        spec = ENDPOINT_CLASSES[name]
        editions = ", ".join(sorted(spec.editions))
        rev_parts = []
        if spec.requires_pack_revision:
            rev_parts.append("pack_revision")
        if spec.requires_query_revision:
            rev_parts.append("query_revision")
        rev_str = ", ".join(rev_parts) if rev_parts else "none"
        lines.append(
            f"| `{spec.endpoint_class}` | {spec.source_kind} | `{spec.method_or_mode}` | "
            f"`{spec.path_pattern}` | {editions} | {spec.permission} | {rev_str} |"
        )
    return "\n".join(lines)
