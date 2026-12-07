"""Installed software inventory collector contract & offline replay adapter (UAD-E09-WP07-T01).

Stdlib only (Python 3.12+). Phase 2 passive inventory collector operating
strictly after the Phase 1 passive inventory gate. Replays only synthetic mock
Fleet REST responses (``fleet-v4.62.0``) and recorded osquery evidence
(``5.14.1``) — zero live network calls, zero host scans, zero elevated
privileges, and zero subprocess or SQL execution.

Core invariants:
- Supports source, ecosystem, package identity, installed version (preserving
  epoch explicitly when present), and architecture without ever collecting
  user file paths or credentials.
- Normalized installations distinguish source ecosystems (e.g., same-name RPM
  and Flatpak records remain distinct) and partial/empty/failed reads never
  mark previously observed software absent.
- Preserves raw payload lineage alongside normalized values and keeps
  unverified or missing fields (such as missing architecture or omitted epoch)
  explicitly null/omitted without guessing.
- Enforces three-collection separation: device-scoped installations emit into
  ``user_data`` wrapped in ``schemas/observations/v1.json`` envelopes with
  ``catalog_id: None`` and ``match_confidence: None``; host-free global Fleet
  software endpoints emit only into ``software_catalog`` without unit/tenant
  identifiers.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

SCHEMA_VERSION = "1.0.0"
FLEET_PIN = "fleet-v4.62.0"
FLEET_VERSION = "4.62.0"
FLEET_COMMIT = "0105dc68e6d702a911db54f99206d0dfff8f0d3f"
FLEET_DOCS_URL = "https://fleetdm.com/docs/api/rest-api"
OSQUERY_PIN = "5.14.1"
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"

UPSTREAM_LICENSE_EXPRESSION = (
    "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)"
)
SELECTED_LICENSE_ROUTE = None
VENDORS_UPSTREAM_SOURCE = False

COLLECTION_CATEGORY = "installed_software_inventory"
MAX_ROWS = 1000
MAX_LIMIT = 1000
MAX_PAGES = 100
MAX_RETRIES = 3
RETRY_AFTER_CAP_SECONDS = 300

KNOWN_RUNTIME_OSES = frozenset({"linux", "macos", "windows"})
UNSUPPORTED_MOBILE_OSES = frozenset({"android", "ios", "ipados"})
FLEET_EDITIONS = frozenset({"free", "premium"})
PERMISSION_SCOPES = frozenset({"unprivileged", "observer", "privileged"})
SOURCE_KINDS = frozenset({"recorded-osquery", "mock-fleet-rest"})

# Dispositions
ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
PHASE1_GATE_REQUIRED = "phase1_gate_required"
REJECTED_UNAPPROVED_TENANT = "rejected_unapproved_tenant"
REJECTED_UNAPPROVED_CATEGORY = "rejected_unapproved_category"
REJECTED_ORG_SCOPE = "rejected_org_scope"
REJECTED_AUTH = "rejected_auth"
REJECTED_PERMISSION = "rejected_permission"
REJECTED_NON_READONLY_IDENTITY = "rejected_non_readonly_identity"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_REDIRECT = "rejected_redirect"
REJECTED_DUPLICATE_CURSOR = "rejected_duplicate_cursor"
PROHIBITED_WRITE = "prohibited_write"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not-yet-verified"
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
RETRYABLE_RATE_LIMITED = "retryable_rate_limited"
RETRYABLE_UPSTREAM_ERROR = "retryable_upstream_error"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        PHASE1_GATE_REQUIRED,
        REJECTED_UNAPPROVED_TENANT,
        REJECTED_UNAPPROVED_CATEGORY,
        REJECTED_ORG_SCOPE,
        REJECTED_AUTH,
        REJECTED_PERMISSION,
        REJECTED_NON_READONLY_IDENTITY,
        REJECTED_EDITION_GATED,
        REJECTED_REDIRECT,
        REJECTED_DUPLICATE_CURSOR,
        PROHIBITED_WRITE,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        OS_PERMISSION_LIMITED,
        REJECTED_RESTRICTED_COLUMN,
        REJECTED_QUERY_SHAPE,
        REJECTED_UNEXPECTED_RESULT,
        RETRYABLE_RATE_LIMITED,
        RETRYABLE_UPSTREAM_ERROR,
    }
)

COMPLETENESS_STATES = frozenset({"complete", "partial", "empty", "failed"})

TAGS = frozenset(
    {
        "same-name-rpm-flatpak",
        "epoch-difference",
        "per-user-path-bait-query",
        "per-user-path-bait-payload",
        "per-user-path-bait-identity",
        "missing-architecture",
        "partial-read",
        "empty-read",
        "phase1-gate",
        "tenant-scope",
        "edition-gate",
        "os-gate",
        "version-pin",
        "permission-denied",
        "prohibited-write",
        "disallowed-query",
        "duplicate-cursor",
        "software-catalog-split",
        "allowed",
    }
)

REQUIRED_TAGS = frozenset(
    {
        "same-name-rpm-flatpak",
        "epoch-difference",
        "per-user-path-bait-query",
        "per-user-path-bait-payload",
        "per-user-path-bait-identity",
        "missing-architecture",
        "partial-read",
        "empty-read",
        "phase1-gate",
        "tenant-scope",
        "edition-gate",
        "os-gate",
        "version-pin",
        "permission-denied",
        "prohibited-write",
        "disallowed-query",
        "duplicate-cursor",
        "software-catalog-split",
    }
)

# Fields that expose user filesystem paths, owners, credentials, or device serials
# and must NEVER be queried or emitted in installed-software inventory output.
FORBIDDEN_PATH_AND_SECRET_FIELDS = frozenset(
    {
        "path",
        "installed_paths",
        "install_location",
        "install_source",
        "installed_path",
        "bundle_path",
        "binary_path",
        "executable_path",
        "exe",
        "file_path",
        "directory",
        "cwd",
        "root",
        "home",
        "home_dir",
        "user_home",
        "user_path",
        "username",
        "user",
        "owner",
        "owner_name",
        "uid",
        "euid",
        "gid",
        "egid",
        "cmdline",
        "command_line",
        "environment",
        "env",
        "env_vars",
        "token",
        "api_token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "private_key",
        "authorization",
        "bearer",
        "enroll_secret",
        "hardware_serial",
        "board_serial",
        "identifying_number",
        "uninstall_string",
    }
)

# Source-to-ecosystem normalization (never collapses distinct ecosystems).
SOURCE_TO_ECOSYSTEM: dict[str, str] = {
    "rpm_packages": "rpm",
    "rpm": "rpm",
    "deb_packages": "deb",
    "deb": "deb",
    "flatpak_packages": "flatpak",
    "flatpak": "flatpak",
    "apps": "macos_bundle",
    "macos_apps": "macos_bundle",
    "macos_bundle": "macos_bundle",
    "programs": "windows_program",
    "windows_programs": "windows_program",
    "msi": "msi",
    "homebrew_packages": "brew",
    "homebrew": "brew",
    "brew": "brew",
    "python_packages": "pep440",
    "pip": "pep440",
}

REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
PROHIBITED_PATH_TOKENS = (
    "/run",
    "/scripts",
    "/queries/run",
    "/enroll",
    "/install",
    "/lock",
    "/unlock",
    "/wipe",
    "/spec/",
    "/secret",
)


@dataclass(frozen=True)
class OsqueryTablePolicy:
    table: str
    spec_path: str
    platforms: frozenset[str]
    permission: str
    ecosystem: str
    allowed_columns: frozenset[str]
    restricted_columns: frozenset[str]


OSQUERY_SOFTWARE_TABLES: dict[str, OsqueryTablePolicy] = {
    "deb_packages": OsqueryTablePolicy(
        table="deb_packages",
        spec_path="specs/linux/deb_packages.table",
        platforms=frozenset({"linux"}),
        permission="unprivileged",
        ecosystem="deb",
        allowed_columns=frozenset(
            {"name", "version", "source", "size", "arch", "revision", "status"}
        ),
        restricted_columns=FORBIDDEN_PATH_AND_SECRET_FIELDS,
    ),
    "rpm_packages": OsqueryTablePolicy(
        table="rpm_packages",
        spec_path="specs/linux/rpm_packages.table",
        platforms=frozenset({"linux"}),
        permission="unprivileged",
        ecosystem="rpm",
        allowed_columns=frozenset(
            {
                "name",
                "version",
                "release",
                "source",
                "size",
                "arch",
                "epoch",
                "install_time",
                "vendor",
            }
        ),
        restricted_columns=FORBIDDEN_PATH_AND_SECRET_FIELDS,
    ),
    "apps": OsqueryTablePolicy(
        table="apps",
        spec_path="specs/darwin/apps.table",
        platforms=frozenset({"macos"}),
        permission="unprivileged",
        ecosystem="macos_bundle",
        allowed_columns=frozenset(
            {
                "name",
                "bundle_executable",
                "bundle_identifier",
                "bundle_name",
                "bundle_short_version",
                "bundle_version",
                "bundle_package_type",
                "display_name",
                "minimum_system_version",
                "category",
                "development_region",
            }
        ),
        restricted_columns=FORBIDDEN_PATH_AND_SECRET_FIELDS,
    ),
    "programs": OsqueryTablePolicy(
        table="programs",
        spec_path="specs/windows/programs.table",
        platforms=frozenset({"windows"}),
        permission="unprivileged",
        ecosystem="windows_program",
        allowed_columns=frozenset(
            {"name", "version", "language", "publisher", "install_date"}
        ),
        restricted_columns=FORBIDDEN_PATH_AND_SECRET_FIELDS,
    ),
}


@dataclass(frozen=True)
class FleetEndpointSpec:
    id: str
    path_template: str
    pattern: re.Pattern[str]
    collection_target: str
    requires_premium_for_team: bool
    experimental: bool


FLEET_SOFTWARE_ENDPOINTS: tuple[FleetEndpointSpec, ...] = (
    FleetEndpointSpec(
        id="fleet-host-detail",
        path_template="/api/v1/fleet/hosts/{id}",
        pattern=re.compile(r"^/api/v1/fleet/hosts/[0-9]+$"),
        collection_target="user_data",
        requires_premium_for_team=True,
        experimental=False,
    ),
    FleetEndpointSpec(
        id="fleet-software-versions",
        path_template="/api/v1/fleet/software/versions",
        pattern=re.compile(r"^/api/v1/fleet/software/versions$"),
        collection_target="software_catalog",
        requires_premium_for_team=True,
        experimental=False,
    ),
    FleetEndpointSpec(
        id="fleet-software-titles",
        path_template="/api/v1/fleet/software/titles",
        pattern=re.compile(r"^/api/v1/fleet/software/titles$"),
        collection_target="software_catalog",
        requires_premium_for_team=True,
        experimental=True,
    ),
)

_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_SELECT_RE = re.compile(
    r"^SELECT\s+(?P<columns>.+?)\s+FROM\s+(?P<table>[a-z_][a-z0-9_]*)"
    r"(?:\s+LIMIT\s+(?P<limit>[0-9]+))?$",
    re.IGNORECASE | re.DOTALL,
)
_COLUMN_RE = re.compile(
    r"^(?:[a-z_][a-z0-9_]*\.)?(?P<column>[a-z_][a-z0-9_]*)$", re.IGNORECASE
)
_FORBIDDEN_SQL_KEYWORDS = (
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "JOIN",
    "PRAGMA",
    "ATTACH",
    "DETACH",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "REPLACE",
    "VACUUM",
    "LOAD_EXTENSION",
    "INTO",
    "OUTFILE",
    "WITH",
    "WHERE",
    "ORDER",
    "GROUP",
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_USER_PATH_SEGMENT_RE = re.compile(
    r"(?i)(?:^|[\\/])(?:users|home)[\\/][^\\/\s]+"
)
_EPOCH_PREFIX_RE = re.compile(r"^([0-9]+):(.*)$")
_NUMERIC_OR_ALPHA_RE = re.compile(r"([0-9]+|[A-Za-z]+|~)")

TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "synthetic",
        "description",
        "pins",
        "license",
        "capabilities",
        "approved_tenants",
        "cases",
    }
)
CASE_REQUIRED_FIELDS = frozenset(
    {"id", "kind", "request", "recorded", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "completeness",
        "absence_inferred",
        "record_count",
        "dropped_fields",
        "records",
    }
)


class SoftwareInventoryError(ValueError):
    """Raised when the fixture, capability surface, or envelope violates contract."""


@dataclass(frozen=True)
class InventoryResult:
    case_id: str
    kind: str
    disposition: str
    completeness: str
    absence_inferred: bool
    records: tuple[dict[str, Any], ...]
    dropped_fields: tuple[str, ...]
    partial_failures: tuple[dict[str, Any], ...]
    incompatible_fields: tuple[dict[str, Any], ...]
    requests_made: int
    pages_consumed: int
    detail: str


def capabilities() -> dict[str, Any]:
    """Return the explicit, JSON-serializable capability matrix for this deliverable."""
    return {
        "phase": "phase_2_passive_inventory",
        "requires_phase1_gate": True,
        "read_only": True,
        "collects_user_file_paths": False,
        "partial_read_marks_absent": False,
        "fleet_pin": FLEET_PIN,
        "osquery_pin": OSQUERY_PIN,
        "license_expression": UPSTREAM_LICENSE_EXPRESSION,
        "selected_license_route": SELECTED_LICENSE_ROUTE,
        "vendored_upstream_source": VENDORS_UPSTREAM_SOURCE,
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "max_pages": MAX_PAGES,
        "verified_oses": sorted(KNOWN_RUNTIME_OSES),
        "unsupported_oses": sorted(UNSUPPORTED_MOBILE_OSES),
        "supported_ecosystems": sorted(set(SOURCE_TO_ECOSYSTEM.values())),
        "forbidden_fields": sorted(FORBIDDEN_PATH_AND_SECRET_FIELDS),
        "osquery_tables": [
            {
                "table": policy.table,
                "spec_path": policy.spec_path,
                "platforms": sorted(policy.platforms),
                "permission": policy.permission,
                "ecosystem": policy.ecosystem,
                "allowed_columns": sorted(policy.allowed_columns),
            }
            for policy in OSQUERY_SOFTWARE_TABLES.values()
        ],
        "fleet_endpoints": [
            {
                "id": spec.id,
                "method": "GET",
                "path_template": spec.path_template,
                "collection_target": spec.collection_target,
                "requires_premium_for_team": spec.requires_premium_for_team,
                "experimental": spec.experimental,
            }
            for spec in FLEET_SOFTWARE_ENDPOINTS
        ],
    }


def _fail(where: str, message: str) -> None:
    raise SoftwareInventoryError(f"{where}: {message}")


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(where, "expected an object")
    return value


def _is_user_or_fs_path(value: str) -> bool:
    """Return True when a string looks like a filesystem or per-user path."""
    stripped = value.strip()
    if not stripped:
        return False
    if stripped.startswith(("/", "~/", "./", "../", "\\\\")):
        return True
    if _WINDOWS_DRIVE_RE.match(stripped):
        return True
    if _USER_PATH_SEGMENT_RE.search(stripped):
        return True
    return False


def _canonical_ecosystem(raw_source: str | None) -> str:
    if not isinstance(raw_source, str) or not raw_source.strip():
        return "unknown"
    return SOURCE_TO_ECOSYSTEM.get(raw_source.strip().lower(), "unknown")


def _parse_version_and_epoch(
    *,
    ecosystem: str,
    raw_version: Any,
    raw_epoch: Any = None,
    raw_release: Any = None,
    raw_revision: Any = None,
    raw_bundle_short_version: Any = None,
    raw_bundle_version: Any = None,
) -> tuple[str | None, dict[str, Any] | None, str | None]:
    """Normalize installed version while preserving explicit vs omitted epoch.

    Returns ``(installed_version, version_components, error_reason)``.
    """
    if ecosystem == "macos_bundle":
        short_ver = (
            raw_bundle_short_version.strip()
            if isinstance(raw_bundle_short_version, str) and raw_bundle_short_version.strip()
            else None
        )
        bundle_ver = (
            raw_bundle_version.strip()
            if isinstance(raw_bundle_version, str) and raw_bundle_version.strip()
            else None
        )
        ver_str = (
            raw_version.strip()
            if isinstance(raw_version, str) and raw_version.strip()
            else (short_ver or bundle_ver)
        )
        if not ver_str:
            return None, None, "missing_version"
        if _is_user_or_fs_path(ver_str):
            return None, None, "user_path_in_version"
        return (
            ver_str,
            {
                "epoch": None,
                "epoch_explicit": False,
                "version": ver_str,
                "release": None,
                "revision": None,
                "bundle_version": bundle_ver,
            },
            None,
        )

    if not isinstance(raw_version, str) or not raw_version.strip():
        return None, None, "missing_version"
    version_text = raw_version.strip()
    if _is_user_or_fs_path(version_text):
        return None, None, "user_path_in_version"

    epoch: int | None = None
    epoch_explicit = False

    if raw_epoch is not None and raw_epoch != "":
        if isinstance(raw_epoch, bool):
            return None, None, "invalid_epoch_type"
        if isinstance(raw_epoch, int):
            if raw_epoch < 0:
                return None, None, "negative_epoch"
            epoch = raw_epoch
            epoch_explicit = True
        elif isinstance(raw_epoch, str):
            stripped_epoch = raw_epoch.strip()
            if not stripped_epoch.isdigit():
                return None, None, "invalid_epoch_string"
            epoch = int(stripped_epoch)
            epoch_explicit = True
        else:
            return None, None, "invalid_epoch_type"

    upstream = version_text
    if ecosystem in {"rpm", "deb"}:
        match = _EPOCH_PREFIX_RE.fullmatch(version_text)
        if match is not None:
            parsed_epoch = int(match.group(1))
            upstream = match.group(2)
            if not upstream:
                return None, None, "empty_version_after_epoch"
            if epoch_explicit and epoch != parsed_epoch:
                return None, None, "conflicting_epoch"
            epoch = parsed_epoch
            epoch_explicit = True

    release_val: str | None = None
    if isinstance(raw_release, str) and raw_release.strip():
        release_val = raw_release.strip()
        if _is_user_or_fs_path(release_val):
            return None, None, "user_path_in_release"

    revision_val: str | None = None
    if isinstance(raw_revision, str) and raw_revision.strip():
        revision_val = raw_revision.strip()
        if _is_user_or_fs_path(revision_val):
            return None, None, "user_path_in_revision"

    base_ver = upstream
    if ecosystem == "rpm" and release_val and not base_ver.endswith(f"-{release_val}"):
        base_ver = f"{base_ver}-{release_val}"
    elif ecosystem == "deb" and revision_val and not base_ver.endswith(f"-{revision_val}"):
        base_ver = f"{base_ver}-{revision_val}"

    installed_version = f"{epoch}:{base_ver}" if epoch_explicit else base_ver
    return (
        installed_version,
        {
            "epoch": epoch,
            "epoch_explicit": epoch_explicit,
            "version": upstream,
            "release": release_val,
            "revision": revision_val,
            "bundle_version": None,
        },
        None,
    )


def _segment_tokens(text: str) -> list[tuple[int, int | str]]:
    tokens: list[tuple[int, int | str]] = []
    for raw_tok in _NUMERIC_OR_ALPHA_RE.findall(text):
        if raw_tok == "~":
            tokens.append((0, ""))
        elif raw_tok.isdigit():
            tokens.append((2, int(raw_tok)))
        else:
            tokens.append((1, raw_tok))
    return tokens


def compare_installed_versions(rec_a: Mapping[str, Any], rec_b: Mapping[str, Any]) -> dict[str, Any]:
    """Compare two normalized installation records within the same ecosystem and identity.

    Returns ``{"comparable": bool, "differ_by": str | None, "result": -1 | 0 | 1 | None}``.
    Cross-ecosystem comparisons (e.g., ``rpm`` vs ``flatpak``) are refused as incomparable.
    """
    eco_a = rec_a.get("ecosystem")
    eco_b = rec_b.get("ecosystem")
    if eco_a != eco_b:
        return {"comparable": False, "differ_by": "ecosystem", "result": None}
    if rec_a.get("package_identity") != rec_b.get("package_identity"):
        return {"comparable": False, "differ_by": "package_identity", "result": None}

    comp_a = rec_a.get("version_components") or {}
    comp_b = rec_b.get("version_components") or {}

    if eco_a in {"rpm", "deb"}:
        epoch_a = comp_a.get("epoch") or 0
        epoch_b = comp_b.get("epoch") or 0
        if epoch_a != epoch_b:
            return {
                "comparable": True,
                "differ_by": "epoch",
                "result": -1 if epoch_a < epoch_b else 1,
            }

    ver_a = str(comp_a.get("version") or rec_a.get("installed_version") or "")
    ver_b = str(comp_b.get("version") or rec_b.get("installed_version") or "")
    toks_a = _segment_tokens(ver_a)
    toks_b = _segment_tokens(ver_b)
    if toks_a != toks_b:
        return {
            "comparable": True,
            "differ_by": "version",
            "result": -1 if toks_a < toks_b else 1,
        }

    tail_a = str(comp_a.get("release") or comp_a.get("revision") or "")
    tail_b = str(comp_b.get("release") or comp_b.get("revision") or "")
    if tail_a != tail_b:
        t_a = _segment_tokens(tail_a)
        t_b = _segment_tokens(tail_b)
        if t_a != t_b:
            return {
                "comparable": True,
                "differ_by": "release",
                "result": -1 if t_a < t_b else 1,
            }

    return {"comparable": True, "differ_by": None, "result": 0}


def evaluate_osquery_sql(sql: Any, os_name: str | None) -> tuple[str, OsqueryTablePolicy | None, tuple[str, ...], str]:
    """Conservative lexical gate for osquery software inventory queries."""
    if not isinstance(sql, str) or not sql.strip():
        return REJECTED_QUERY_SHAPE, None, (), "query must be a non-empty string"
    if "\x00" in sql:
        return REJECTED_QUERY_SHAPE, None, (), "query contains a NUL byte"
    if "--" in sql or "/*" in sql or "*/" in sql:
        return REJECTED_QUERY_SHAPE, None, (), "SQL comments are not allowed"

    statement = sql.strip()
    if statement.endswith(";"):
        statement = statement[:-1].rstrip()
    if ";" in statement:
        return REJECTED_QUERY_SHAPE, None, (), "exactly one SQL statement is allowed"

    for keyword in _FORBIDDEN_SQL_KEYWORDS:
        if re.search(rf"\b{keyword}\b", statement, re.IGNORECASE):
            return REJECTED_QUERY_SHAPE, None, (), f"SQL keyword {keyword} is not allowed"

    if len(re.findall(r"\bSELECT\b", statement, re.IGNORECASE)) != 1:
        return REJECTED_QUERY_SHAPE, None, (), "exactly one SELECT statement is allowed"

    match = _SELECT_RE.fullmatch(statement)
    if match is None:
        return (
            REJECTED_QUERY_SHAPE,
            None,
            (),
            "expected SELECT <columns> FROM <table> [LIMIT n]",
        )

    table_name = match.group("table").lower()
    table_policy = OSQUERY_SOFTWARE_TABLES.get(table_name)
    if table_policy is None:
        return (
            REJECTED_QUERY_SHAPE,
            None,
            (),
            f"table {table_name!r} is not in the installed-software allowlist",
        )

    if os_name is not None:
        if not isinstance(os_name, str) or os_name in UNSUPPORTED_MOBILE_OSES:
            return (
                UNSUPPORTED_FOR_OS,
                table_policy,
                (),
                f"operating system {os_name!r} has no osquery software runtime",
            )
        if os_name not in KNOWN_RUNTIME_OSES:
            return (
                NOT_YET_VERIFIED,
                table_policy,
                (),
                f"operating system {os_name!r} is not verified at osquery {OSQUERY_PIN}",
            )
        if os_name not in table_policy.platforms:
            return (
                UNSUPPORTED_FOR_OS,
                table_policy,
                (),
                f"table {table_name!r} is not built for operating system {os_name!r}",
            )

    limit = match.group("limit")
    if limit is not None and (int(limit) < 1 or int(limit) > MAX_LIMIT):
        return (
            REJECTED_QUERY_SHAPE,
            table_policy,
            (),
            f"LIMIT {limit} must be between 1 and {MAX_LIMIT}",
        )

    columns: list[str] = []
    seen: set[str] = set()
    for part in match.group("columns").split(","):
        col_match = _COLUMN_RE.fullmatch(part.strip())
        if col_match is None:
            return (
                REJECTED_QUERY_SHAPE,
                table_policy,
                (),
                "projected columns must be bare column names",
            )
        col = col_match.group("column").lower()
        if col in seen:
            return REJECTED_QUERY_SHAPE, table_policy, (), f"duplicate column {col!r}"
        seen.add(col)
        if col in table_policy.restricted_columns:
            return (
                REJECTED_RESTRICTED_COLUMN,
                table_policy,
                (),
                f"column {col!r} is restricted (user path or secret) and never collected",
            )
        if col not in table_policy.allowed_columns:
            return (
                REJECTED_QUERY_SHAPE,
                table_policy,
                (),
                f"column {col!r} is not allowlisted for {table_name!r}",
            )
        columns.append(col)

    return ACCEPTED, table_policy, tuple(columns), "approved software inventory query"


def _normalize_software_item(
    raw_item: Any,
    *,
    default_source: str,
    collection_target: str,
    allowed_fields: frozenset[str] | None = None,
) -> tuple[dict[str, Any] | None, set[str], list[dict[str, Any]], str | None]:
    """Normalize one software entry, stripping path/secret fields and never guessing missing arch.

    Returns ``(normalized_record, dropped_field_names, incompatible_fields, fatal_error)``.
    """
    if not isinstance(raw_item, dict):
        return None, set(), [], "software entry must be an object"

    dropped: set[str] = set()
    incompatible: list[dict[str, Any]] = []
    sanitized_raw: dict[str, Any] = {}

    for key, val in raw_item.items():
        lowered = key.lower()
        if lowered in FORBIDDEN_PATH_AND_SECRET_FIELDS:
            dropped.add(key)
            continue
        if isinstance(val, str) and _is_user_or_fs_path(val) and lowered not in {
            "name",
            "package_id",
            "bundle_identifier",
            "version",
            "source",
        }:
            dropped.add(key)
            continue
        if allowed_fields is not None and lowered not in allowed_fields:
            dropped.add(key)
            continue
        sanitized_raw[key] = val

    raw_source = sanitized_raw.get("source")
    if default_source in {"rpm_packages", "deb_packages", "apps", "programs"}:
        effective_source = default_source
    elif isinstance(raw_source, str) and raw_source.strip():
        effective_source = raw_source.strip()
    else:
        effective_source = default_source

    if _is_user_or_fs_path(effective_source):
        return None, dropped, incompatible, "user path detected in source field"

    ecosystem = _canonical_ecosystem(effective_source)

    raw_name = sanitized_raw.get("name") or sanitized_raw.get("display_name") or sanitized_raw.get("bundle_name")
    if not isinstance(raw_name, str) or not raw_name.strip():
        return None, dropped, incompatible, "missing or invalid software name"
    name = raw_name.strip()
    if _is_user_or_fs_path(name):
        return None, dropped, incompatible, "user path bait rejected in software name"

    raw_pkg_id = sanitized_raw.get("bundle_identifier") or sanitized_raw.get("package_id")
    package_id: str | None = None
    if raw_pkg_id is not None:
        if not isinstance(raw_pkg_id, str):
            incompatible.append({"field": "package_id", "reason": "expected string"})
        elif raw_pkg_id.strip():
            if _is_user_or_fs_path(raw_pkg_id):
                return None, dropped, incompatible, "user path bait rejected in package_id"
            package_id = raw_pkg_id.strip()

    installed_version, version_components, ver_err = _parse_version_and_epoch(
        ecosystem=ecosystem,
        raw_version=sanitized_raw.get("version"),
        raw_epoch=sanitized_raw.get("epoch"),
        raw_release=sanitized_raw.get("release"),
        raw_revision=sanitized_raw.get("revision"),
        raw_bundle_short_version=sanitized_raw.get("bundle_short_version"),
        raw_bundle_version=sanitized_raw.get("bundle_version"),
    )
    if ver_err is not None or installed_version is None or version_components is None:
        return None, dropped, incompatible, ver_err or "invalid version"

    # Architecture: NEVER guessed when omitted, null, or empty.
    architecture: str | None = None
    if "arch" in sanitized_raw or "architecture" in sanitized_raw:
        arch_key = "arch" if "arch" in sanitized_raw else "architecture"
        raw_arch = sanitized_raw[arch_key]
        if raw_arch is None:
            arch_status = "null"
        elif not isinstance(raw_arch, str):
            arch_status = "incompatible"
            incompatible.append({"field": "architecture", "reason": "expected string"})
        elif not raw_arch.strip():
            arch_status = "empty"
        elif _is_user_or_fs_path(raw_arch):
            return None, dropped, incompatible, "user path bait rejected in architecture"
        else:
            architecture = raw_arch.strip()
            arch_status = "present"
    else:
        arch_status = "omitted"

    publisher_raw = sanitized_raw.get("publisher") or sanitized_raw.get("vendor")
    publisher = (
        publisher_raw.strip()
        if isinstance(publisher_raw, str) and publisher_raw.strip()
        else None
    )

    ident_core = package_id if package_id is not None else name
    package_identity = f"{ecosystem}:{ident_core}"
    installation_key = (
        f"{ecosystem}|{package_identity}|{installed_version}|"
        f"{architecture if architecture is not None else 'arch-unspecified'}"
    )

    field_status = {
        "source": "present" if effective_source else "omitted",
        "ecosystem": "present" if ecosystem != "unknown" else "unverified",
        "package_identity": "present",
        "installed_version": "present",
        "epoch": "present" if version_components["epoch_explicit"] else "omitted",
        "architecture": arch_status,
    }

    is_partial = bool(dropped or incompatible or arch_status != "present")
    record = {
        "collection_target": collection_target,
        "record_kind": (
            "installed_software"
            if collection_target == "user_data"
            else "software_catalog_entry"
        ),
        "source": effective_source,
        "ecosystem": ecosystem,
        "package_identity": package_identity,
        "name": name,
        "package_id": package_id,
        "installed_version": installed_version,
        "version_components": version_components,
        "architecture": architecture,
        "publisher": publisher,
        "installation_key": installation_key,
        "field_status": field_status,
        "quality_state": "partial" if is_partial else "observed",
        "raw_sanitized": sanitized_raw,
    }
    return record, dropped, incompatible, None


def _refuse(
    case_id: str,
    kind: str,
    disposition: str,
    detail: str,
    *,
    completeness: str = "failed",
    requests_made: int = 0,
    pages_consumed: int = 0,
    dropped_fields: tuple[str, ...] = (),
) -> InventoryResult:
    return InventoryResult(
        case_id=case_id,
        kind=kind,
        disposition=disposition,
        completeness=completeness,
        absence_inferred=False,
        records=(),
        dropped_fields=dropped_fields,
        partial_failures=(),
        incompatible_fields=(),
        requests_made=requests_made,
        pages_consumed=pages_consumed,
        detail=detail,
    )


def _check_common_gates(
    case_id: str,
    kind: str,
    request: Mapping[str, Any],
    approved_tenants: set[str],
) -> InventoryResult | None:
    if request.get("phase1_passed") is not True:
        return _refuse(
            case_id,
            kind,
            PHASE1_GATE_REQUIRED,
            "Phase 1 passive inventory gate has not passed",
        )
    tenant_id = request.get("tenant_id")
    if not isinstance(tenant_id, str) or tenant_id not in approved_tenants:
        return _refuse(
            case_id,
            kind,
            REJECTED_UNAPPROVED_TENANT,
            f"tenant {tenant_id!r} is not approved for installed software inventory",
        )
    category = request.get("collection_category")
    if category != COLLECTION_CATEGORY:
        return _refuse(
            case_id,
            kind,
            REJECTED_UNAPPROVED_CATEGORY,
            f"collection_category {category!r} is outside passive software inventory",
        )
    os_name = request.get("os")
    if os_name is not None:
        if not isinstance(os_name, str) or os_name in UNSUPPORTED_MOBILE_OSES:
            return _refuse(
                case_id,
                kind,
                UNSUPPORTED_FOR_OS,
                f"operating system {os_name!r} is outside desktop/server software inventory",
            )
        if os_name not in KNOWN_RUNTIME_OSES:
            return _refuse(
                case_id,
                kind,
                NOT_YET_VERIFIED,
                f"operating system {os_name!r} is not verified at pinned version",
            )
    return None


def _collect_recorded_osquery(
    case_id: str,
    request: Mapping[str, Any],
    recorded: Any,
) -> InventoryResult:
    osquery_ver = request.get("osquery_version", OSQUERY_PIN)
    if osquery_ver != OSQUERY_PIN:
        return _refuse(
            case_id,
            "recorded-osquery",
            NOT_YET_VERIFIED,
            f"osquery version {osquery_ver!r} does not match pin {OSQUERY_PIN!r}",
        )

    perm_scope = request.get("permission_scope", "unprivileged")
    if perm_scope != "unprivileged":
        return _refuse(
            case_id,
            "recorded-osquery",
            OS_PERMISSION_LIMITED,
            f"permission_scope {perm_scope!r} exceeds unprivileged passive read boundary",
        )

    os_name = request.get("os")
    sql = request.get("query")
    decision, table_policy, allowed_cols, reason = evaluate_osquery_sql(sql, os_name)
    if decision != ACCEPTED or table_policy is None:
        return _refuse(case_id, "recorded-osquery", decision, reason)

    if not isinstance(recorded, dict):
        return _refuse(
            case_id,
            "recorded-osquery",
            REJECTED_UNEXPECTED_RESULT,
            "recorded osquery payload must be an object",
        )

    status = recorded.get("status", 0)
    if isinstance(status, bool) or not isinstance(status, int):
        return _refuse(
            case_id,
            "recorded-osquery",
            REJECTED_UNEXPECTED_RESULT,
            "recorded osquery status must be an integer",
        )
    if status != 0:
        err_msg = str(recorded.get("error") or "non-zero osquery status").lower()
        if any(tok in err_msg for tok in ("permission", "denied", "tcc", "access")):
            return _refuse(
                case_id,
                "recorded-osquery",
                OS_PERMISSION_LIMITED,
                f"recorded osquery permission denial (status {status})",
            )
        return _refuse(
            case_id,
            "recorded-osquery",
            REJECTED_UNEXPECTED_RESULT,
            f"recorded osquery failed with status {status}",
        )

    rows = recorded.get("rows")
    if not isinstance(rows, list):
        return _refuse(
            case_id,
            "recorded-osquery",
            REJECTED_UNEXPECTED_RESULT,
            "recorded osquery payload must contain a 'rows' list",
        )

    if not rows:
        return InventoryResult(
            case_id=case_id,
            kind="recorded-osquery",
            disposition=ACCEPTED_EMPTY,
            completeness="empty",
            absence_inferred=False,
            records=(),
            dropped_fields=(),
            partial_failures=(),
            incompatible_fields=(),
            requests_made=0,
            pages_consumed=1,
            detail="recorded osquery read returned 0 rows; software not marked absent",
        )

    truncated = len(rows) > MAX_ROWS or bool(recorded.get("partial", False))
    bounded_rows = rows[:MAX_ROWS]

    records: list[dict[str, Any]] = []
    dropped_all: set[str] = set()
    incompat_all: list[dict[str, Any]] = []
    partial_failures: list[dict[str, Any]] = []
    allowed_set = frozenset(allowed_cols)

    for idx, row in enumerate(bounded_rows):
        rec, dropped, incompat, fatal_err = _normalize_software_item(
            row,
            default_source=table_policy.table,
            collection_target="user_data",
            allowed_fields=allowed_set,
        )
        dropped_all.update(dropped)
        incompat_all.extend(incompat)
        if fatal_err is not None:
            return _refuse(
                case_id,
                "recorded-osquery",
                REJECTED_UNEXPECTED_RESULT,
                f"row {idx}: {fatal_err}",
                pages_consumed=1,
                dropped_fields=tuple(sorted(dropped_all)),
            )
        if rec is not None:
            records.append(rec)

    if truncated and recorded.get("partial_reason"):
        partial_failures.append(
            {"stage": "recorded_osquery", "reason": str(recorded["partial_reason"])}
        )

    any_partial = (
        truncated
        or bool(dropped_all)
        or bool(incompat_all)
        or any(r["quality_state"] == "partial" for r in records)
    )
    disposition = ACCEPTED_PARTIAL if any_partial else ACCEPTED
    completeness = "partial" if truncated else "complete"
    return InventoryResult(
        case_id=case_id,
        kind="recorded-osquery",
        disposition=disposition,
        completeness=completeness,
        absence_inferred=False,
        records=tuple(records),
        dropped_fields=tuple(sorted(dropped_all)),
        partial_failures=tuple(partial_failures),
        incompatible_fields=tuple(incompat_all),
        requests_made=0,
        pages_consumed=1,
        detail=(
            f"normalized {len(records)} {table_policy.ecosystem} record(s)"
            + (f"; dropped fields {sorted(dropped_all)}" if dropped_all else "")
        ),
    )


def _match_fleet_endpoint(path: str) -> FleetEndpointSpec | None:
    for spec in FLEET_SOFTWARE_ENDPOINTS:
        if spec.pattern.fullmatch(path):
            return spec
    return None


def _is_prohibited_fleet_request(method: str, path: str) -> bool:
    if method != "GET":
        return True
    if not path.startswith("/api/v1/fleet/"):
        return True
    lowered = path.lower()
    return any(tok in lowered for tok in PROHIBITED_PATH_TOKENS)


def _collect_mock_fleet_rest(
    case_id: str,
    request: Mapping[str, Any],
    recorded: Any,
) -> InventoryResult:
    fleet_ver = request.get("fleet_version", FLEET_PIN)
    if fleet_ver != FLEET_PIN:
        return _refuse(
            case_id,
            "mock-fleet-rest",
            NOT_YET_VERIFIED,
            f"Fleet version {fleet_ver!r} does not match pin {FLEET_PIN!r}",
        )

    method = str(request.get("method") or "GET").upper()
    raw_url = str(request.get("path") or "")
    parsed = urlparse(raw_url)
    path = parsed.path
    query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))

    if _is_prohibited_fleet_request(method, path):
        return _refuse(
            case_id,
            "mock-fleet-rest",
            PROHIBITED_WRITE,
            f"prohibited method/path {method} {path!r} refused pre-wire",
        )

    spec = _match_fleet_endpoint(path)
    if spec is None:
        return _refuse(
            case_id,
            "mock-fleet-rest",
            REJECTED_QUERY_SHAPE,
            f"endpoint {path!r} is outside approved installed-software inventory paths",
        )

    edition = request.get("fleet_edition", "free")
    if edition not in FLEET_EDITIONS:
        return _refuse(
            case_id,
            "mock-fleet-rest",
            NOT_YET_VERIFIED,
            f"unknown Fleet edition {edition!r}",
        )
    if edition == "free" and spec.requires_premium_for_team and "team_id" in query_params:
        return _refuse(
            case_id,
            "mock-fleet-rest",
            REJECTED_EDITION_GATED,
            "team_id filter requires Fleet Premium",
        )

    if not isinstance(recorded, dict):
        return _refuse(
            case_id,
            "mock-fleet-rest",
            REJECTED_UNEXPECTED_RESULT,
            "mock Fleet REST fixture payload must be an object",
        )

    # Check handshake / observer identity & tenant/org scope
    me = recorded.get("me")
    if isinstance(me, dict):
        if me.get("api_only") is not True or me.get("global_role") not in {"observer", "observer_plus", None}:
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_NON_READONLY_IDENTITY,
                "Fleet credential must be api_only Observer",
            )
        if request.get("org_id") and me.get("org_id") and me.get("org_id") != request.get("org_id"):
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_ORG_SCOPE,
                "org_id mismatch between request and /me identity",
            )
        if request.get("team_id") is not None and me.get("team_ids") is not None:
            if request.get("team_id") not in me["team_ids"]:
                return _refuse(
                    case_id,
                    "mock-fleet-rest",
                    REJECTED_ORG_SCOPE,
                    "team_id outside Observer token team scope",
                )

    pages = recorded.get("pages")
    if not isinstance(pages, list) or not pages:
        return _refuse(
            case_id,
            "mock-fleet-rest",
            REJECTED_UNEXPECTED_RESULT,
            "mock Fleet REST payload must provide a non-empty 'pages' list",
        )

    records: list[dict[str, Any]] = []
    dropped_all: set[str] = set()
    incompat_all: list[dict[str, Any]] = []
    partial_failures: list[dict[str, Any]] = []
    seen_cursors: set[str] = set()
    requests_made = 0
    pages_consumed = 0
    incomplete_pagination = False

    for page_idx, page in enumerate(pages[:MAX_PAGES]):
        if not isinstance(page, dict):
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_UNEXPECTED_RESULT,
                f"page {page_idx} must be an object",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )

        cursor = page.get("cursor")
        if cursor is not None:
            if not isinstance(cursor, str) or not cursor:
                return _refuse(
                    case_id,
                    "mock-fleet-rest",
                    REJECTED_UNEXPECTED_RESULT,
                    f"page {page_idx}: invalid cursor",
                    requests_made=requests_made,
                    pages_consumed=pages_consumed,
                )
            if cursor in seen_cursors:
                return _refuse(
                    case_id,
                    "mock-fleet-rest",
                    REJECTED_DUPLICATE_CURSOR,
                    f"duplicate cursor {cursor!r} detected; stopping without re-request",
                    requests_made=requests_made,
                    pages_consumed=pages_consumed,
                )
            seen_cursors.add(cursor)

        status = page.get("status", 200)
        requests_made += 1

        if status in REDIRECT_STATUS_CODES:
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_REDIRECT,
                f"HTTP {status} redirect refused without following Location",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )
        if status == 401:
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_AUTH,
                "HTTP 401 unauthorized; no retry",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )
        if status == 402:
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_EDITION_GATED,
                "HTTP 402 payment required; Fleet edition gated",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )
        if status == 403:
            if records:
                partial_failures.append({"page": page_idx, "status": 403, "error": "ForbiddenError"})
                incomplete_pagination = True
                break
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_PERMISSION,
                "HTTP 403 forbidden for Observer scope",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )
        if status == 429 or status >= 500:
            err_label = "RateLimitError" if status == 429 else "UpstreamTransientError"
            if records:
                partial_failures.append({"page": page_idx, "status": status, "error": err_label})
                incomplete_pagination = True
                break
            disp = RETRYABLE_RATE_LIMITED if status == 429 else RETRYABLE_UPSTREAM_ERROR
            return _refuse(
                case_id,
                "mock-fleet-rest",
                disp,
                f"HTTP {status} {err_label} on page {page_idx}",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )
        if status != 200:
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_UNEXPECTED_RESULT,
                f"unexpected HTTP status {status}",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )

        pages_consumed += 1
        body = page.get("body")
        if not isinstance(body, dict):
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_UNEXPECTED_RESULT,
                f"page {page_idx} missing object body",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )

        # Scope verification on host payload
        if spec.id == "fleet-host-detail":
            host = body.get("host")
            if not isinstance(host, dict):
                return _refuse(
                    case_id,
                    "mock-fleet-rest",
                    REJECTED_UNEXPECTED_RESULT,
                    "host detail payload must contain 'host' object",
                    requests_made=requests_made,
                    pages_consumed=pages_consumed,
                )
            if request.get("org_id") and host.get("org_id") and host.get("org_id") != request.get("org_id"):
                return _refuse(
                    case_id,
                    "mock-fleet-rest",
                    REJECTED_ORG_SCOPE,
                    "host org_id mismatch",
                    requests_made=requests_made,
                    pages_consumed=pages_consumed,
                )
            items = host.get("software")
            if items is None:
                items = []
        elif spec.id == "fleet-software-versions":
            items = body.get("software")
        else:
            items = body.get("software_titles")

        if not isinstance(items, list):
            return _refuse(
                case_id,
                "mock-fleet-rest",
                REJECTED_UNEXPECTED_RESULT,
                f"page {page_idx}: software payload array missing",
                requests_made=requests_made,
                pages_consumed=pages_consumed,
            )

        for item_idx, item in enumerate(items):
            if len(records) >= MAX_ROWS:
                incomplete_pagination = True
                partial_failures.append(
                    {"page": page_idx, "error": "MaxRowsReached", "limit": MAX_ROWS}
                )
                break
            rec, dropped, incompat, fatal_err = _normalize_software_item(
                item,
                default_source="fleet_software",
                collection_target=spec.collection_target,
            )
            dropped_all.update(dropped)
            incompat_all.extend(incompat)
            if fatal_err is not None:
                return _refuse(
                    case_id,
                    "mock-fleet-rest",
                    REJECTED_UNEXPECTED_RESULT,
                    f"page {page_idx} item {item_idx}: {fatal_err}",
                    requests_made=requests_made,
                    pages_consumed=pages_consumed,
                    dropped_fields=tuple(sorted(dropped_all)),
                )
            if rec is not None:
                records.append(rec)

        meta = body.get("meta")
        if isinstance(meta, dict):
            next_cursor = meta.get("next_cursor")
            if next_cursor and next_cursor in seen_cursors:
                return _refuse(
                    case_id,
                    "mock-fleet-rest",
                    REJECTED_DUPLICATE_CURSOR,
                    f"next_cursor {next_cursor!r} repeats previously seen cursor",
                    requests_made=requests_made,
                    pages_consumed=pages_consumed,
                )
            if meta.get("has_next_results") is True and page_idx == len(pages) - 1:
                incomplete_pagination = True
                partial_failures.append(
                    {"page": page_idx, "error": "TruncatedPagination", "has_next_results": True}
                )

    if not records and not incomplete_pagination:
        return InventoryResult(
            case_id=case_id,
            kind="mock-fleet-rest",
            disposition=ACCEPTED_EMPTY,
            completeness="empty",
            absence_inferred=False,
            records=(),
            dropped_fields=tuple(sorted(dropped_all)),
            partial_failures=tuple(partial_failures),
            incompatible_fields=tuple(incompat_all),
            requests_made=requests_made,
            pages_consumed=pages_consumed,
            detail="Fleet REST software read returned 0 items; software not marked absent",
        )

    any_partial = (
        incomplete_pagination
        or bool(partial_failures)
        or bool(dropped_all)
        or bool(incompat_all)
        or any(r["quality_state"] == "partial" for r in records)
    )
    disposition = ACCEPTED_PARTIAL if any_partial else ACCEPTED
    completeness = "partial" if incomplete_pagination else "complete"
    return InventoryResult(
        case_id=case_id,
        kind="mock-fleet-rest",
        disposition=disposition,
        completeness=completeness,
        absence_inferred=False,
        records=tuple(records),
        dropped_fields=tuple(sorted(dropped_all)),
        partial_failures=tuple(partial_failures),
        incompatible_fields=tuple(incompat_all),
        requests_made=requests_made,
        pages_consumed=pages_consumed,
        detail=(
            f"normalized {len(records)} Fleet software record(s) across {pages_consumed} page(s)"
            + (f"; dropped fields {sorted(dropped_all)}" if dropped_all else "")
        ),
    )


def collect(
    case: Mapping[str, Any],
    *,
    approved_tenants: list[str] | set[str],
) -> InventoryResult:
    """Evaluate gates and normalize one synthetic installed-software inventory case."""
    case_id = str(case.get("id") or "")
    kind = str(case.get("kind") or "")
    request = case.get("request")
    if not isinstance(request, dict):
        return _refuse(case_id, kind, REJECTED_UNEXPECTED_RESULT, "request must be an object")

    refusal = _check_common_gates(case_id, kind, request, set(approved_tenants))
    if refusal is not None:
        return refusal

    if kind == "recorded-osquery":
        return _collect_recorded_osquery(case_id, request, case.get("recorded"))
    if kind == "mock-fleet-rest":
        return _collect_mock_fleet_rest(case_id, request, case.get("recorded"))
    return _refuse(
        case_id,
        kind,
        REJECTED_UNEXPECTED_RESULT,
        f"unsupported case kind {kind!r}",
    )


def reconcile_prior_inventory(
    prior_installations: list[Mapping[str, Any]],
    result: InventoryResult,
    *,
    queried_ecosystem: str | None = None,
) -> dict[str, Any]:
    """Evaluate reconciliation safety: partial/empty/failed reads NEVER mark software absent.

    Even on a complete single-ecosystem read, installations belonging to other
    ecosystems (e.g., ``flatpak`` during an ``rpm`` read) are preserved.
    """
    prior_keys = [str(item["installation_key"]) for item in prior_installations]
    current_keys = {str(rec["installation_key"]) for rec in result.records}

    if result.completeness != "complete" or result.disposition != ACCEPTED:
        return {
            "absence_inferred": False,
            "reconciliation_policy": "preserve_all_prior_on_partial_or_empty_read",
            "preserved_keys": tuple(sorted(prior_keys)),
            "absent_keys": (),
        }

    absent: list[str] = []
    preserved: list[str] = []
    for item in prior_installations:
        key = str(item["installation_key"])
        eco = str(item.get("ecosystem") or "")
        if key in current_keys:
            preserved.append(key)
        elif queried_ecosystem is not None and eco != queried_ecosystem:
            preserved.append(key)
        elif queried_ecosystem is None:
            # Multi-source host read only marks absent if explicitly complete; keep explicit.
            absent.append(key)
        else:
            absent.append(key)

    return {
        "absence_inferred": bool(absent),
        "reconciliation_policy": "ecosystem_scoped_complete_reconciliation",
        "preserved_keys": tuple(sorted(preserved)),
        "absent_keys": tuple(sorted(absent)),
    }


def _bounded_source_record_id(ecosystem: str, installation_key: str) -> str:
    prefix = f"fleet-software:{ecosystem}:"
    candidate = f"{prefix}{installation_key}"
    if len(candidate) <= 256:
        return candidate
    digest = hashlib.sha256(installation_key.encode("utf-8")).hexdigest()[:24]
    return f"{prefix}sha256:{digest}"[:256]


def build_observations(
    result: InventoryResult,
    *,
    source_id: str,
    device_id: str,
    observation_id_prefix: str = "40000000-0000-4000-8000-",
    observed_at: str,
    ingested_at: str,
    collector_version: str = "installed-software-inventory-1",
) -> list[dict[str, Any]]:
    """Wrap ``user_data`` installed software records in ``schemas/observations/v1.json`` envelopes."""
    if result.disposition not in {ACCEPTED, ACCEPTED_PARTIAL}:
        raise SoftwareInventoryError(
            f"case {result.case_id}: cannot build observations for disposition {result.disposition!r}"
        )
    for label, val in (("source_id", source_id), ("device_id", device_id)):
        if not isinstance(val, str) or not _UUID_RE.fullmatch(val):
            raise SoftwareInventoryError(f"{label} must be a lowercase UUID")

    envelopes: list[dict[str, Any]] = []
    for index, record in enumerate(result.records):
        if record.get("collection_target") != "user_data":
            continue
        obs_id = f"{observation_id_prefix}{index + 1:012x}"
        if not _UUID_RE.fullmatch(obs_id):
            raise SoftwareInventoryError(f"invalid generated observation_id {obs_id!r}")
        quality_state = (
            "partial"
            if result.disposition == ACCEPTED_PARTIAL or record.get("quality_state") == "partial"
            else "observed"
        )
        reasons = [result.detail] if quality_state == "partial" and result.detail else []
        envelopes.append(
            {
                "source_id": source_id,
                "source_record_id": _bounded_source_record_id(
                    record["ecosystem"], record["installation_key"]
                ),
                "device_id": device_id,
                "observation_id": obs_id,
                "observed_at": observed_at,
                "ingested_at": ingested_at,
                "schema_version": "1.0.0",
                "collector_version": collector_version,
                "raw_value": {
                    "source": record["source"],
                    "fields": dict(record["raw_sanitized"]),
                },
                "normalized_value": {
                    "collection_target": "user_data",
                    "completeness": result.completeness,
                    "absence_inferred": result.absence_inferred,
                    "source": record["source"],
                    "ecosystem": record["ecosystem"],
                    "package_identity": record["package_identity"],
                    "name": record["name"],
                    "package_id": record["package_id"],
                    "installed_version": record["installed_version"],
                    "version_components": dict(record["version_components"]),
                    "architecture": record["architecture"],
                    "publisher": record["publisher"],
                    "installation_key": record["installation_key"],
                    "field_status": dict(record["field_status"]),
                },
                "catalog_id": None,
                "match_confidence": None,
                "quality": {
                    "state": quality_state,
                    "reasons": reasons,
                },
            }
        )
    return envelopes


def build_catalog_candidates(result: InventoryResult) -> list[dict[str, Any]]:
    """Return ``software_catalog``-scoped entries stripped of any unit or tenant identifiers."""
    candidates: list[dict[str, Any]] = []
    for record in result.records:
        if record.get("collection_target") != "software_catalog":
            continue
        candidates.append(
            {
                "collection_target": "software_catalog",
                "source": record["source"],
                "ecosystem": record["ecosystem"],
                "package_identity": record["package_identity"],
                "name": record["name"],
                "package_id": record["package_id"],
                "installed_version": record["installed_version"],
                "version_components": dict(record["version_components"]),
                "architecture": record["architecture"],
                "publisher": record["publisher"],
            }
        )
    return candidates


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate ``installed-software-inventory.json``; fail closed on schema or coverage drift."""
    fixture = _mapping(document, "fixture")
    keys = set(fixture)
    missing = TOP_LEVEL_FIELDS - keys
    if missing:
        _fail("fixture", f"missing required fields: {sorted(missing)}")
    extra = keys - TOP_LEVEL_FIELDS
    if extra:
        _fail("fixture", f"unknown fields: {sorted(extra)}")
    if fixture["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")
    if fixture["synthetic"] is not True:
        _fail("synthetic", "fixture must be explicitly marked synthetic: true")
    if not isinstance(fixture["description"], str) or not fixture["description"].strip():
        _fail("description", "expected non-empty string")

    pins = _mapping(fixture["pins"], "pins")
    if pins != {"fleet": FLEET_PIN, "osquery": OSQUERY_PIN}:
        _fail("pins", f"expected exact pins fleet={FLEET_PIN!r}, osquery={OSQUERY_PIN!r}")

    lic = _mapping(fixture["license"], "license")
    if lic != {
        "expression": UPSTREAM_LICENSE_EXPRESSION,
        "selected_route": SELECTED_LICENSE_ROUTE,
        "vendored_upstream_source": VENDORS_UPSTREAM_SOURCE,
    }:
        _fail("license", "license separation metadata drifted from contract")

    if fixture["capabilities"] != capabilities():
        _fail("capabilities", "capabilities block drifted from module capabilities()")

    approved = fixture["approved_tenants"]
    if not isinstance(approved, list) or not approved or not all(
        isinstance(t, str) and t for t in approved
    ):
        _fail("approved_tenants", "expected non-empty list of tenant strings")

    cases = fixture["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "expected non-empty list of replay cases")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for idx, raw_case in enumerate(cases):
        where = f"cases[{idx}]"
        case = _mapping(raw_case, where)
        c_keys = set(case)
        c_missing = CASE_REQUIRED_FIELDS - c_keys
        if c_missing:
            _fail(where, f"missing fields: {sorted(c_missing)}")
        c_extra = c_keys - (CASE_REQUIRED_FIELDS | CASE_OPTIONAL_FIELDS)
        if c_extra:
            _fail(where, f"unknown fields: {sorted(c_extra)}")

        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
            _fail(where, f"invalid kebab-case id {cid!r}")
        if cid in seen_ids:
            _fail(where, f"duplicate case id {cid!r}")
        seen_ids.add(cid)

        if case["kind"] not in SOURCE_KINDS:
            _fail(where, f"invalid kind {case['kind']!r}")

        expected = _mapping(case["expected"], f"{where}.expected")
        if set(expected) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exact fields {sorted(EXPECTED_FIELDS)}")
        if expected["disposition"] not in DISPOSITIONS:
            _fail(f"{where}.expected.disposition", f"unknown disposition {expected['disposition']!r}")
        if expected["completeness"] not in COMPLETENESS_STATES:
            _fail(f"{where}.expected.completeness", f"unknown completeness {expected['completeness']!r}")
        if not isinstance(expected["absence_inferred"], bool):
            _fail(f"{where}.expected.absence_inferred", "must be a boolean")
        if expected["completeness"] != "complete" and expected["absence_inferred"] is not False:
            _fail(f"{where}.expected.absence_inferred", "partial/empty/failed reads must never infer absence")
        if not isinstance(expected["record_count"], int) or expected["record_count"] < 0:
            _fail(f"{where}.expected.record_count", "must be non-negative int")
        if not isinstance(expected["records"], list) or len(expected["records"]) != expected["record_count"]:
            _fail(f"{where}.expected.records", "length must match record_count")

        tags = case["tags"]
        if not isinstance(tags, list) or not tags:
            _fail(f"{where}.tags", "expected non-empty list")
        for tag in tags:
            if tag not in TAGS:
                _fail(f"{where}.tags", f"unknown tag {tag!r}")
            seen_tags.add(tag)

    missing_tags = REQUIRED_TAGS - seen_tags
    if missing_tags:
        _fail("cases", f"missing required replay coverage tags: {sorted(missing_tags)}")

    return document


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the replay fixture from disk."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise SoftwareInventoryError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SoftwareInventoryError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 hex digest of the fixture file bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def replay(fixture: Mapping[str, Any]) -> list[InventoryResult]:
    """Replay every case in a validated fixture and return ordered results."""
    approved = list(fixture["approved_tenants"])
    return [collect(case, approved_tenants=approved) for case in fixture["cases"]]


def _project_record_summary(rec: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "collection_target": rec["collection_target"],
        "source": rec["source"],
        "ecosystem": rec["ecosystem"],
        "package_identity": rec["package_identity"],
        "name": rec["name"],
        "package_id": rec["package_id"],
        "installed_version": rec["installed_version"],
        "epoch": rec["version_components"]["epoch"],
        "architecture": rec["architecture"],
        "quality_state": rec["quality_state"],
    }


def project_result_records(result: InventoryResult) -> list[dict[str, Any]]:
    """Return the stable comparable record projection asserted against fixture expectations."""
    return [_project_record_summary(rec) for rec in result.records]


def render_capability_table() -> str:
    """Render the Markdown capability table embedded in the specification."""
    caps = capabilities()
    lines = [
        "| capability | value |",
        "|---|---|",
        f"| `phase` | {caps['phase']} |",
        f"| `requires_phase1_gate` | {str(caps['requires_phase1_gate']).lower()} |",
        f"| `read_only` | {str(caps['read_only']).lower()} |",
        f"| `collects_user_file_paths` | {str(caps['collects_user_file_paths']).lower()} |",
        f"| `partial_read_marks_absent` | {str(caps['partial_read_marks_absent']).lower()} |",
        f"| `fleet_pin` | `{caps['fleet_pin']}` |",
        f"| `osquery_pin` | `{caps['osquery_pin']}` |",
        f"| `supported_ecosystems` | {', '.join(f'`{e}`' for e in caps['supported_ecosystems'])} |",
        f"| `verified_oses` | {', '.join(caps['verified_oses'])} |",
        f"| `unsupported_oses` | {', '.join(caps['unsupported_oses'])} |",
        f"| `osquery_tables` | {', '.join('`' + t['table'] + '`' for t in caps['osquery_tables'])} |",
        f"| `fleet_endpoints` | {', '.join('`GET ' + e['path_template'] + '`' for e in caps['fleet_endpoints'])} |",
        f"| `max_rows` | {caps['max_rows']} |",
    ]
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the Markdown replay case table embedded in the specification."""
    lines = [
        "| case | kind | OS | disposition | completeness | absence inferred | records | dropped fields |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        req = case["request"]
        exp = case["expected"]
        dropped = ", ".join(f"`{f}`" for f in exp["dropped_fields"]) if exp["dropped_fields"] else "none"
        lines.append(
            f"| `{case['id']}` | {case['kind']} | {req.get('os') or 'any'} | "
            f"`{exp['disposition']}` | `{exp['completeness']}` | "
            f"{str(exp['absence_inferred']).lower()} | {exp['record_count']} | {dropped} |"
        )
    return "\n".join(lines)
