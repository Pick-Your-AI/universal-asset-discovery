"""Startup validator for UAD environment overlays (UAD-E17-WP07-T01, #1284).

Type-checks URLs, environment name, tenant defaults, timeout bounds, TLS policy,
PostgreSQL three-collection separation, and required secret reference names
against ``config/environment.schema.json``. Refuses unresolved references,
malformed payloads, and production loopback/disabled-TLS configurations fail
closed without ever printing raw input or resolved secret values.

Python 3.12+ standard library only; 100% offline.
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCHEMA_PATH = REPO_ROOT / "config" / "environment.schema.json"

SCHEMA_VERSION = "1.0.0"
ALLOWED_ENVIRONMENTS = frozenset({"dev", "staging", "production"})
ALLOWED_TLS_VERSIONS = frozenset({"TLSv1.3", "TLSv1.2", "none"})
ALLOWED_ISOLATION_MODES = frozenset({"strict", "dev_explicit"})

SECRET_REF_RE = re.compile(
    r"^secretref://(?P<env_ns>[a-z0-9-]+)/(?P<class_slug>[a-z0-9-]+)/(?P<scope_id>[a-z0-9-]+)"
    r"(?:#(?P<version>[A-Za-z0-9._-]+))?$"
)
TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
DB_PATH_RE = re.compile(r"^/[A-Za-z0-9_.-]+$")
UNRESOLVED_PLACEHOLDER_RE = re.compile(r"(?:\$\{[^}]*\}|\{\{[^}]*\}\}|^<[^>]+>$)")
INLINE_SECRET_RE = re.compile(
    r"(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"sk[-_]live_[A-Za-z0-9]{10,}|eyJ[A-Za-z0-9_-]{10,}\.|"
    r"^(?:postgresql|postgres)://[^/\s]+:[^/\s]+@)",
    re.IGNORECASE,
)

ENV_SECRET_NAMESPACES: dict[str, frozenset[str]] = {
    "dev": frozenset({"dev", "local-test"}),
    "staging": frozenset({"staging"}),
    "production": frozenset({"production"}),
}

REQUIRED_TOP_KEYS = (
    "schema_version",
    "environment",
    "endpoints",
    "tls",
    "tenant_defaults",
    "timeouts",
    "secret_refs",
    "collections",
)
REQUIRED_ENDPOINT_KEYS = ("api_url", "ingest_url", "dashboard_url", "database_url")
HTTP_ENDPOINT_KEYS = ("api_url", "ingest_url", "dashboard_url")
REQUIRED_TLS_KEYS = (
    "enabled",
    "min_version",
    "verify_certificates",
    "allow_self_signed",
    "require_mtls_for_collectors",
    "allow_insecure_fallback",
)
REQUIRED_TENANT_KEYS = (
    "isolation_mode",
    "require_tenant_context",
    "allow_fallback_tenant",
    "default_tenant_id",
    "max_tenants_per_query",
    "default_retention_days",
    "passive_discovery_only",
    "compute_opt_in_default",
)
REQUIRED_COLLECTION_SCHEMAS = {
    "user_data_schema": "user_data",
    "hardware_catalog_schema": "hardware_catalog",
    "software_catalog_schema": "software_catalog",
}
REQUIRED_SECRET_REF_KEYS = (
    "postgres_user_data_dsn_ref",
    "postgres_hardware_catalog_dsn_ref",
    "postgres_software_catalog_dsn_ref",
    "api_signing_key_ref",
    "collector_ca_bundle_ref",
)
POSTGRES_DSN_REF_KEYS = (
    "postgres_user_data_dsn_ref",
    "postgres_hardware_catalog_dsn_ref",
    "postgres_software_catalog_dsn_ref",
)
TIMEOUT_BOUNDS: dict[str, tuple[int, int]] = {
    "startup_check_timeout_ms": (100, 30000),
    "db_connect_timeout_ms": (100, 30000),
    "db_query_timeout_ms": (100, 60000),
    "http_request_timeout_ms": (100, 60000),
    "secret_resolve_timeout_ms": (100, 15000),
    "graceful_shutdown_timeout_ms": (1000, 120000),
}

LOOPBACK_HOSTNAMES = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)
LOOPBACK_SUFFIXES = (".localhost", ".local", ".internal.test", ".fixture")
LOOPBACK_PREFIXES = ("fixture.", "mock.", "loopback.")


class ErrorCode(str, Enum):
    MALFORMED_JSON = "malformed_json"
    OVERLAY_READ_ERROR = "overlay_read_error"
    INVALID_TYPE = "invalid_type"
    MISSING_FIELD = "missing_field"
    UNKNOWN_FIELD = "unknown_field"
    INVALID_SCHEMA_VERSION = "invalid_schema_version"
    UNKNOWN_ENVIRONMENT = "unknown_environment"
    INVALID_URL = "invalid_url"
    EMBEDDED_URL_CREDENTIALS = "embedded_url_credentials"
    LOOPBACK_ENDPOINT_REJECTED = "loopback_endpoint_rejected"
    INSECURE_ENDPOINT_SCHEME = "insecure_endpoint_scheme"
    TLS_DISABLED = "tls_disabled"
    INSECURE_TLS_POLICY = "insecure_tls_policy"
    INVALID_TENANT_DEFAULTS = "invalid_tenant_defaults"
    PASSIVE_DISCOVERY_DISABLED = "passive_discovery_disabled"
    COMPUTE_OPT_IN_NOT_DEFAULT_FALSE = "compute_opt_in_not_default_false"
    INVALID_COLLECTION_BOUNDARY = "invalid_collection_boundary"
    TIMEOUT_OUT_OF_BOUNDS = "timeout_out_of_bounds"
    TIMEOUT_RELATION_INVALID = "timeout_relation_invalid"
    INVALID_SECRET_REF = "invalid_secret_ref"
    INLINE_SECRET_REJECTED = "inline_secret_rejected"
    SECRET_REF_ENV_MISMATCH = "secret_ref_env_mismatch"
    UNRESOLVED_SECRET_REFERENCE = "unresolved_secret_reference"


@dataclass(frozen=True)
class ValidationIssue:
    """Sanitized validation finding containing field name and code only."""

    field: str
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"field": self.field, "code": self.code, "message": self.message}


@dataclass(frozen=True)
class ValidationResult:
    """Result of startup overlay validation without any secret values."""

    valid: bool
    environment: str | None
    issues: tuple[ValidationIssue, ...]
    checked_secret_refs: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "environment": self.environment,
            "issues": [issue.to_dict() for issue in self.issues],
            "checked_secret_refs": list(self.checked_secret_refs),
        }


class StartupValidationError(Exception):
    """Fail-closed startup rejection carrying only sanitized field/code diagnostics."""

    def __init__(self, result: ValidationResult) -> None:
        self.result = result
        summary = ", ".join(f"{item.field}:{item.code}" for item in result.issues)
        super().__init__(f"startup environment validation failed ({summary})")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_strict_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _issue(issues: list[ValidationIssue], field: str, code: ErrorCode, message: str) -> None:
    issues.append(ValidationIssue(field=field, code=code.value, message=message))


def _check_object_keys(
    obj: Any,
    *,
    prefix: str,
    required: tuple[str, ...],
    issues: list[ValidationIssue],
) -> bool:
    if not isinstance(obj, dict):
        _issue(issues, prefix, ErrorCode.INVALID_TYPE, f"{prefix} must be a JSON object")
        return False
    for key in required:
        if key not in obj:
            field = f"{prefix}.{key}" if prefix != "<root>" else key
            _issue(issues, field, ErrorCode.MISSING_FIELD, f"missing required field {field}")
    allowed = set(required)
    for key in sorted(obj):
        if key not in allowed:
            field = f"{prefix}.{key}" if prefix != "<root>" else key
            _issue(issues, field, ErrorCode.UNKNOWN_FIELD, f"unexpected field {field}")
    return True


def _is_loopback_or_fixture_host(hostname: str) -> bool:
    host = hostname.strip("[]").lower().rstrip(".")
    if not host:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_unspecified or ip.is_link_local
    except ValueError:
        pass
    if host in LOOPBACK_HOSTNAMES:
        return True
    if host.endswith(LOOPBACK_SUFFIXES) or host.startswith(LOOPBACK_PREFIXES):
        return True
    return False


def _has_unresolved_template_syntax(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if UNRESOLVED_PLACEHOLDER_RE.search(stripped):
        return True
    if stripped.startswith("$"):
        return True
    if "unresolved" in stripped.lower():
        return True
    return False


def load_schema(schema_path: Path = DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
    """Load and sanity-check the JSON Schema artifact at ``schema_path``."""
    data = json.loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "$schema" not in data or "properties" not in data:
        raise ValueError(f"invalid schema structure in {schema_path}")
    return data


def _validate_environment(
    overlay: dict[str, Any],
    issues: list[ValidationIssue],
) -> str | None:
    if "schema_version" in overlay and overlay["schema_version"] != SCHEMA_VERSION:
        _issue(
            issues,
            "schema_version",
            ErrorCode.INVALID_SCHEMA_VERSION,
            f"schema_version must equal {SCHEMA_VERSION}",
        )
    if "environment" not in overlay:
        return None
    env = overlay["environment"]
    if not isinstance(env, str):
        _issue(issues, "environment", ErrorCode.INVALID_TYPE, "environment must be a string")
        return None
    if env not in ALLOWED_ENVIRONMENTS:
        _issue(
            issues,
            "environment",
            ErrorCode.UNKNOWN_ENVIRONMENT,
            "environment must be one of dev, staging, production",
        )
        return None
    return env


def _validate_single_url(
    field: str,
    value: Any,
    *,
    allowed_schemes: frozenset[str],
    tls_schemes: frozenset[str],
    env: str | None,
    require_db_path: bool,
    issues: list[ValidationIssue],
) -> None:
    if not isinstance(value, str):
        _issue(issues, field, ErrorCode.INVALID_TYPE, f"{field} must be a string URL")
        return
    if not value or value != value.strip() or any(ch.isspace() or ord(ch) < 32 for ch in value):
        _issue(issues, field, ErrorCode.INVALID_URL, f"{field} contains empty or whitespace/control input")
        return
    try:
        parsed = urlsplit(value)
    except ValueError:
        _issue(issues, field, ErrorCode.INVALID_URL, f"{field} is not a valid URI")
        return
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None:
        _issue(
            issues,
            field,
            ErrorCode.EMBEDDED_URL_CREDENTIALS,
            f"{field} must not embed inline credentials",
        )
    if not scheme or not parsed.netloc or parsed.hostname is None:
        _issue(issues, field, ErrorCode.INVALID_URL, f"{field} must include scheme and host")
        return
    try:
        port = parsed.port
    except ValueError:
        _issue(issues, field, ErrorCode.INVALID_URL, f"{field} specifies an invalid port")
        return
    if port is not None and not (1 <= port <= 65535):
        _issue(issues, field, ErrorCode.INVALID_URL, f"{field} port must be in 1..65535")
    if require_db_path and not DB_PATH_RE.fullmatch(parsed.path):
        _issue(issues, field, ErrorCode.INVALID_URL, f"{field} must specify a valid database path")
    if scheme not in allowed_schemes:
        code = (
            ErrorCode.INSECURE_ENDPOINT_SCHEME
            if env in {"staging", "production"} and scheme in {"http", "ws", "postgresql"}
            else ErrorCode.INVALID_URL
        )
        _issue(
            issues,
            field,
            code,
            f"{field} scheme is not permitted for the target environment",
        )
    elif env in {"staging", "production"} and scheme not in tls_schemes:
        _issue(
            issues,
            field,
            ErrorCode.INSECURE_ENDPOINT_SCHEME,
            f"{field} must use an encrypted transport scheme",
        )
    if env in {"staging", "production"} and _is_loopback_or_fixture_host(parsed.hostname):
        _issue(
            issues,
            field,
            ErrorCode.LOOPBACK_ENDPOINT_REJECTED,
            f"{field} rejects loopback or fixture endpoints outside dev",
        )


def _validate_endpoints(
    overlay: dict[str, Any],
    env: str | None,
    issues: list[ValidationIssue],
) -> None:
    endpoints = overlay.get("endpoints")
    if not _check_object_keys(
        endpoints,
        prefix="endpoints",
        required=REQUIRED_ENDPOINT_KEYS,
        issues=issues,
    ):
        return
    http_allowed = (
        frozenset({"https"})
        if env in {"staging", "production"}
        else frozenset({"http", "https"})
    )
    db_allowed = (
        frozenset({"postgresql+tls"})
        if env in {"staging", "production"}
        else frozenset({"postgresql", "postgresql+tls"})
    )
    for key in HTTP_ENDPOINT_KEYS:
        if key in endpoints:
            _validate_single_url(
                f"endpoints.{key}",
                endpoints[key],
                allowed_schemes=http_allowed,
                tls_schemes=frozenset({"https"}),
                env=env,
                require_db_path=False,
                issues=issues,
            )
    if "database_url" in endpoints:
        _validate_single_url(
            "endpoints.database_url",
            endpoints["database_url"],
            allowed_schemes=db_allowed,
            tls_schemes=frozenset({"postgresql+tls"}),
            env=env,
            require_db_path=True,
            issues=issues,
        )


def _validate_tls(
    overlay: dict[str, Any],
    env: str | None,
    issues: list[ValidationIssue],
) -> None:
    tls = overlay.get("tls")
    if not _check_object_keys(tls, prefix="tls", required=REQUIRED_TLS_KEYS, issues=issues):
        return
    for bool_key in (
        "enabled",
        "verify_certificates",
        "allow_self_signed",
        "require_mtls_for_collectors",
        "allow_insecure_fallback",
    ):
        if bool_key in tls and not _is_strict_bool(tls[bool_key]):
            _issue(issues, f"tls.{bool_key}", ErrorCode.INVALID_TYPE, f"tls.{bool_key} must be boolean")
    if "min_version" in tls:
        min_ver = tls["min_version"]
        if not isinstance(min_ver, str):
            _issue(issues, "tls.min_version", ErrorCode.INVALID_TYPE, "tls.min_version must be string")
        elif min_ver not in ALLOWED_TLS_VERSIONS:
            _issue(
                issues,
                "tls.min_version",
                ErrorCode.INSECURE_TLS_POLICY,
                "tls.min_version must be TLSv1.3, TLSv1.2, or none",
            )

    if env in {"staging", "production"}:
        if tls.get("enabled") is False:
            _issue(
                issues,
                "tls.enabled",
                ErrorCode.TLS_DISABLED,
                f"tls.enabled must be true in {env}",
            )
        if tls.get("verify_certificates") is False:
            _issue(
                issues,
                "tls.verify_certificates",
                ErrorCode.INSECURE_TLS_POLICY,
                f"tls.verify_certificates must be true in {env}",
            )
        if tls.get("allow_self_signed") is True:
            _issue(
                issues,
                "tls.allow_self_signed",
                ErrorCode.INSECURE_TLS_POLICY,
                f"tls.allow_self_signed must be false in {env}",
            )
        if tls.get("require_mtls_for_collectors") is False:
            _issue(
                issues,
                "tls.require_mtls_for_collectors",
                ErrorCode.INSECURE_TLS_POLICY,
                f"tls.require_mtls_for_collectors must be true in {env}",
            )
        if tls.get("allow_insecure_fallback") is True:
            _issue(
                issues,
                "tls.allow_insecure_fallback",
                ErrorCode.INSECURE_TLS_POLICY,
                f"tls.allow_insecure_fallback must be false in {env}",
            )
        min_ver = tls.get("min_version")
        if env == "production" and isinstance(min_ver, str) and min_ver in ALLOWED_TLS_VERSIONS and min_ver != "TLSv1.3":
            _issue(
                issues,
                "tls.min_version",
                ErrorCode.INSECURE_TLS_POLICY,
                "tls.min_version must be TLSv1.3 in production",
            )
        if env == "staging" and min_ver == "none":
            _issue(
                issues,
                "tls.min_version",
                ErrorCode.INSECURE_TLS_POLICY,
                "tls.min_version cannot be none in staging",
            )
    elif env == "dev":
        if tls.get("enabled") is True and tls.get("min_version") == "none":
            _issue(
                issues,
                "tls.min_version",
                ErrorCode.INSECURE_TLS_POLICY,
                "tls.min_version cannot be none when tls.enabled is true",
            )
        if tls.get("enabled") is False and isinstance(tls.get("min_version"), str) and tls.get("min_version") in ALLOWED_TLS_VERSIONS and tls.get("min_version") != "none":
            _issue(
                issues,
                "tls.min_version",
                ErrorCode.INSECURE_TLS_POLICY,
                "tls.min_version must be explicitly 'none' when tls.enabled is false",
            )


def _validate_tenant_defaults(
    overlay: dict[str, Any],
    env: str | None,
    issues: list[ValidationIssue],
) -> None:
    td = overlay.get("tenant_defaults")
    if not _check_object_keys(
        td,
        prefix="tenant_defaults",
        required=REQUIRED_TENANT_KEYS,
        issues=issues,
    ):
        return
    mode = td.get("isolation_mode")
    if "isolation_mode" in td:
        if not isinstance(mode, str):
            _issue(issues, "tenant_defaults.isolation_mode", ErrorCode.INVALID_TYPE, "isolation_mode must be string")
        elif mode not in ALLOWED_ISOLATION_MODES:
            _issue(
                issues,
                "tenant_defaults.isolation_mode",
                ErrorCode.INVALID_TENANT_DEFAULTS,
                "isolation_mode must be strict or dev_explicit",
            )
        elif env in {"staging", "production"} and mode != "strict":
            _issue(
                issues,
                "tenant_defaults.isolation_mode",
                ErrorCode.INVALID_TENANT_DEFAULTS,
                f"isolation_mode must be strict in {env}",
            )

    for bool_key in (
        "require_tenant_context",
        "allow_fallback_tenant",
        "passive_discovery_only",
        "compute_opt_in_default",
    ):
        if bool_key in td and not _is_strict_bool(td[bool_key]):
            _issue(
                issues,
                f"tenant_defaults.{bool_key}",
                ErrorCode.INVALID_TYPE,
                f"tenant_defaults.{bool_key} must be boolean",
            )

    if td.get("passive_discovery_only") is False:
        _issue(
            issues,
            "tenant_defaults.passive_discovery_only",
            ErrorCode.PASSIVE_DISCOVERY_DISABLED,
            "passive_discovery_only must remain true at startup",
        )
    if td.get("compute_opt_in_default") is True:
        _issue(
            issues,
            "tenant_defaults.compute_opt_in_default",
            ErrorCode.COMPUTE_OPT_IN_NOT_DEFAULT_FALSE,
            "compute_opt_in_default must be false; compute requires explicit opt-in",
        )

    if env in {"staging", "production"}:
        if td.get("require_tenant_context") is False:
            _issue(
                issues,
                "tenant_defaults.require_tenant_context",
                ErrorCode.INVALID_TENANT_DEFAULTS,
                f"require_tenant_context must be true in {env}",
            )
        if td.get("allow_fallback_tenant") is True:
            _issue(
                issues,
                "tenant_defaults.allow_fallback_tenant",
                ErrorCode.INVALID_TENANT_DEFAULTS,
                f"allow_fallback_tenant must be false in {env}",
            )

    allow_fallback = td.get("allow_fallback_tenant")
    default_tenant = td.get("default_tenant_id")
    if "default_tenant_id" in td:
        if default_tenant is not None and not isinstance(default_tenant, str):
            _issue(
                issues,
                "tenant_defaults.default_tenant_id",
                ErrorCode.INVALID_TYPE,
                "default_tenant_id must be a string or null",
            )
        elif allow_fallback is False and default_tenant is not None:
            _issue(
                issues,
                "tenant_defaults.default_tenant_id",
                ErrorCode.INVALID_TENANT_DEFAULTS,
                "default_tenant_id must be null when allow_fallback_tenant is false",
            )
        elif allow_fallback is True:
            if not isinstance(default_tenant, str) or not TENANT_ID_RE.fullmatch(default_tenant):
                _issue(
                    issues,
                    "tenant_defaults.default_tenant_id",
                    ErrorCode.INVALID_TENANT_DEFAULTS,
                    "default_tenant_id must be an explicit lowercase slug when fallback is enabled",
                )

    if "max_tenants_per_query" in td:
        val = td["max_tenants_per_query"]
        if not _is_strict_int(val):
            _issue(
                issues,
                "tenant_defaults.max_tenants_per_query",
                ErrorCode.INVALID_TYPE,
                "max_tenants_per_query must be an integer",
            )
        elif not (1 <= val <= 100):
            _issue(
                issues,
                "tenant_defaults.max_tenants_per_query",
                ErrorCode.INVALID_TENANT_DEFAULTS,
                "max_tenants_per_query must be within 1..100",
            )
        elif (env in {"staging", "production"} or mode == "strict") and val != 1:
            _issue(
                issues,
                "tenant_defaults.max_tenants_per_query",
                ErrorCode.INVALID_TENANT_DEFAULTS,
                "max_tenants_per_query must be 1 under strict tenant isolation",
            )

    if "default_retention_days" in td:
        ret = td["default_retention_days"]
        if not _is_strict_int(ret):
            _issue(
                issues,
                "tenant_defaults.default_retention_days",
                ErrorCode.INVALID_TYPE,
                "default_retention_days must be an integer",
            )
        elif not (1 <= ret <= 3650):
            _issue(
                issues,
                "tenant_defaults.default_retention_days",
                ErrorCode.INVALID_TENANT_DEFAULTS,
                "default_retention_days must be within 1..3650",
            )


def _validate_timeouts(
    overlay: dict[str, Any],
    issues: list[ValidationIssue],
) -> None:
    timeouts = overlay.get("timeouts")
    if not _check_object_keys(
        timeouts,
        prefix="timeouts",
        required=tuple(TIMEOUT_BOUNDS),
        issues=issues,
    ):
        return
    for key, (low, high) in TIMEOUT_BOUNDS.items():
        if key not in timeouts:
            continue
        val = timeouts[key]
        if not _is_strict_int(val):
            _issue(issues, f"timeouts.{key}", ErrorCode.INVALID_TYPE, f"timeouts.{key} must be an integer")
        elif not (low <= val <= high):
            _issue(
                issues,
                f"timeouts.{key}",
                ErrorCode.TIMEOUT_OUT_OF_BOUNDS,
                f"timeouts.{key} must be within {low}..{high} ms",
            )
    conn = timeouts.get("db_connect_timeout_ms")
    query = timeouts.get("db_query_timeout_ms")
    if _is_strict_int(conn) and _is_strict_int(query) and conn > query:
        _issue(
            issues,
            "timeouts.db_connect_timeout_ms",
            ErrorCode.TIMEOUT_RELATION_INVALID,
            "db_connect_timeout_ms must not exceed db_query_timeout_ms",
        )


def _validate_collections(
    overlay: dict[str, Any],
    issues: list[ValidationIssue],
) -> None:
    collections = overlay.get("collections")
    if not _check_object_keys(
        collections,
        prefix="collections",
        required=tuple(REQUIRED_COLLECTION_SCHEMAS),
        issues=issues,
    ):
        return
    for key, expected in REQUIRED_COLLECTION_SCHEMAS.items():
        if key not in collections:
            continue
        val = collections[key]
        if not isinstance(val, str):
            _issue(issues, f"collections.{key}", ErrorCode.INVALID_TYPE, f"collections.{key} must be string")
        elif val != expected:
            _issue(
                issues,
                f"collections.{key}",
                ErrorCode.INVALID_COLLECTION_BOUNDARY,
                f"collections.{key} must equal {expected}",
            )


def _resolve_secret_ref(
    ref_name: str,
    secret_resolver: Mapping[str, str] | Callable[[str], str | None],
) -> bool:
    """Resolve a secret reference safely without exposing any value."""
    try:
        resolved = secret_resolver(ref_name) if callable(secret_resolver) else secret_resolver.get(ref_name)
    except Exception:
        return False
    if not isinstance(resolved, str):
        return False
    if _has_unresolved_template_syntax(resolved):
        return False
    return True


def _validate_secret_refs(
    overlay: dict[str, Any],
    env: str | None,
    secret_resolver: Mapping[str, str] | Callable[[str], str | None] | None,
    require_resolver: bool,
    issues: list[ValidationIssue],
) -> tuple[str, ...]:
    secret_refs = overlay.get("secret_refs")
    if not _check_object_keys(
        secret_refs,
        prefix="secret_refs",
        required=REQUIRED_SECRET_REF_KEYS,
        issues=issues,
    ):
        return ()

    checked_fields: list[str] = []
    dsn_ref_values: dict[str, str] = {}
    for key in REQUIRED_SECRET_REF_KEYS:
        if key not in secret_refs:
            continue
        field = f"secret_refs.{key}"
        checked_fields.append(field)
        val = secret_refs[key]
        if not isinstance(val, str):
            _issue(issues, field, ErrorCode.INVALID_TYPE, f"{field} must be a string reference")
            continue
        if _has_unresolved_template_syntax(val):
            _issue(
                issues,
                field,
                ErrorCode.UNRESOLVED_SECRET_REFERENCE,
                f"{field} contains an unresolved template or empty reference",
            )
            continue
        if INLINE_SECRET_RE.search(val):
            _issue(
                issues,
                field,
                ErrorCode.INLINE_SECRET_REJECTED,
                f"{field} must be a secret reference, never an inline secret",
            )
            continue
        match = SECRET_REF_RE.fullmatch(val)
        if not match:
            code = (
                ErrorCode.INLINE_SECRET_REJECTED
                if not val.startswith("secretref://") and len(val) >= 16 and not val.startswith("${")
                else ErrorCode.INVALID_SECRET_REF
            )
            _issue(
                issues,
                field,
                code,
                f"{field} must use canonical secretref://<env>/<class>/<scope>[#<version>] format",
            )
            continue
        if env is not None and match.group("env_ns") not in ENV_SECRET_NAMESPACES[env]:
            _issue(
                issues,
                field,
                ErrorCode.SECRET_REF_ENV_MISMATCH,
                f"{field} secret namespace does not match target environment",
            )
            continue
        if key in POSTGRES_DSN_REF_KEYS:
            dsn_ref_values[key] = val
        if secret_resolver is None:
            if require_resolver:
                _issue(
                    issues,
                    field,
                    ErrorCode.UNRESOLVED_SECRET_REFERENCE,
                    f"{field} cannot be resolved without a secret resolver",
                )
        elif not _resolve_secret_ref(val, secret_resolver):
            _issue(
                issues,
                field,
                ErrorCode.UNRESOLVED_SECRET_REFERENCE,
                f"{field} failed secret resolution",
            )

    if len(dsn_ref_values) == len(POSTGRES_DSN_REF_KEYS) and len(set(dsn_ref_values.values())) != len(POSTGRES_DSN_REF_KEYS):
        _issue(
            issues,
            "secret_refs",
            ErrorCode.INVALID_COLLECTION_BOUNDARY,
            "user_data, hardware_catalog, and software_catalog must use distinct DSN secret references",
        )
    return tuple(checked_fields)


def validate_overlay(
    overlay: Any,
    *,
    secret_resolver: Mapping[str, str] | Callable[[str], str | None] | None = None,
    require_resolver: bool = False,
    schema: dict[str, Any] | None = None,
) -> ValidationResult:
    """Validate an environment overlay mapping fail-closed without leaking values."""
    if schema is not None and (not isinstance(schema, dict) or "properties" not in schema):
        raise ValueError("schema must be a loaded JSON schema dictionary")
    issues: list[ValidationIssue] = []
    if not _check_object_keys(
        overlay,
        prefix="<root>",
        required=REQUIRED_TOP_KEYS,
        issues=issues,
    ):
        return ValidationResult(
            valid=False,
            environment=None,
            issues=tuple(issues),
            checked_secret_refs=(),
        )
    env = _validate_environment(overlay, issues)
    _validate_endpoints(overlay, env, issues)
    _validate_tls(overlay, env, issues)
    _validate_tenant_defaults(overlay, env, issues)
    _validate_timeouts(overlay, issues)
    _validate_collections(overlay, issues)
    checked_refs = _validate_secret_refs(
        overlay,
        env,
        secret_resolver,
        require_resolver,
        issues,
    )
    return ValidationResult(
        valid=not issues,
        environment=env,
        issues=tuple(issues),
        checked_secret_refs=checked_refs,
    )


def validate_overlay_text(
    raw_text: str,
    *,
    secret_resolver: Mapping[str, str] | Callable[[str], str | None] | None = None,
    require_resolver: bool = False,
    schema: dict[str, Any] | None = None,
) -> ValidationResult:
    """Parse JSON text safely and validate overlay without echoing raw input."""
    try:
        parsed = json.loads(raw_text)
    except (ValueError, TypeError):
        return ValidationResult(
            valid=False,
            environment=None,
            issues=(
                ValidationIssue(
                    field="<root>",
                    code=ErrorCode.MALFORMED_JSON.value,
                    message="overlay input is not valid JSON",
                ),
            ),
            checked_secret_refs=(),
        )
    return validate_overlay(
        parsed,
        secret_resolver=secret_resolver,
        require_resolver=require_resolver,
        schema=schema,
    )


def validate_overlay_file(
    overlay_path: Path,
    *,
    secret_resolver: Mapping[str, str] | Callable[[str], str | None] | None = None,
    require_resolver: bool = False,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
) -> ValidationResult:
    """Load and validate an overlay JSON file fail-closed."""
    schema = load_schema(schema_path)
    try:
        raw_text = overlay_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ValidationResult(
            valid=False,
            environment=None,
            issues=(
                ValidationIssue(
                    field="<root>",
                    code=ErrorCode.OVERLAY_READ_ERROR.value,
                    message="unable to read overlay file as UTF-8",
                ),
            ),
            checked_secret_refs=(),
        )
    return validate_overlay_text(
        raw_text,
        secret_resolver=secret_resolver,
        require_resolver=require_resolver,
        schema=schema,
    )


def assert_startup_overlay_valid(
    overlay: Any,
    *,
    secret_resolver: Mapping[str, str] | Callable[[str], str | None] | None = None,
    require_resolver: bool = True,
    schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Enforce startup overlay validation and return a sanitized summary dict."""
    result = validate_overlay(
        overlay,
        secret_resolver=secret_resolver,
        require_resolver=require_resolver,
        schema=schema,
    )
    if not result.valid:
        raise StartupValidationError(result)
    return {
        "valid": True,
        "environment": result.environment,
        "checked_secret_refs": list(result.checked_secret_refs),
    }


def _load_resolver_manifest(path: Path) -> dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("resolver manifest must be a JSON object")
    return {str(k): str(v) for k, v in data.items() if isinstance(v, str)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a UAD environment overlay at startup without printing values."
    )
    parser.add_argument("--overlay", type=Path, required=True, help="Path to overlay JSON file")
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA_PATH, help="Path to environment.schema.json")
    parser.add_argument(
        "--resolver-manifest",
        type=Path,
        default=None,
        help="Optional JSON mapping of secretref:// names to synthetic/resolved values",
    )
    parser.add_argument(
        "--require-resolver",
        action="store_true",
        help="Fail closed if no resolver manifest is supplied",
    )
    parser.add_argument("--json", action="store_true", help="Emit sanitized JSON report")
    args = parser.parse_args(argv)

    try:
        resolver = _load_resolver_manifest(args.resolver_manifest) if args.resolver_manifest else None
        result = validate_overlay_file(
            args.overlay,
            secret_resolver=resolver,
            require_resolver=args.require_resolver,
            schema_path=args.schema,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {type(exc).__name__}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    elif result.valid:
        print(f"OK environment={result.environment} refs={len(result.checked_secret_refs)}")
    else:
        for issue in result.issues:
            print(f"{issue.field}: {issue.code} ({issue.message})", file=sys.stderr)
    return 0 if result.valid else 1


if __name__ == "__main__":
    sys.exit(main())
