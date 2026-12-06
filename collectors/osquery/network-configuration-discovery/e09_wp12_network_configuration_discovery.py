"""Network configuration discovery contract & offline replay adapter (UAD-E09-WP12-T01).

Stdlib only (Python 3.12+). Phase 2 passive collector operating strictly after
the Phase 1 passive inventory gate and explicit network-configuration consent.
Replays synthetic mock Fleet Observer REST responses (``fleet-v4.62.0``) and
recorded osquery evidence (``5.14.1``) over consented local interface category
and coarse connectivity/configuration state only.

Privacy, scope, and safety invariants:
- Never executes osquery, never opens sockets, never runs subprocesses, and
  never performs host, subnet, or port probing.
- Excludes IP, MAC, SSID, BSSID, gateway, subnet, and neighbor/topology detail
  by default (even when present as address-like bait in recorded payloads).
- Keeps missing/denied permissions explicitly ``unknown`` (never coerced to
  ``link_down`` or ``disabled``) and never infers off-host reachability or
  network topology.
- Wraps accepted/partial/empty/permission-unknown summaries in
  ``schemas/observations/v1.json`` targeting PostgreSQL ``user_data`` only, and
  blocks raw fixtures or unit network observations from ``hardware_catalog``
  and ``software_catalog``.

Pinned upstream references (no upstream source vendored):
- osquery ``5.14.1`` (``specs/interface_details.table``, ``specs/routes.table``,
  ``specs/darwin/wifi_status.table``; ``Apache-2.0 OR GPL-2.0-only``,
  ``SELECTED_LICENSE_ROUTE = None``)
- Fleet ``fleet-v4.62.0`` (Observer read-only ``GET /api/v1/fleet/hosts*``)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any

SCHEMA_VERSION = "1.0.0"
OSQUERY_PIN = "5.14.1"
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"
FLEET_PIN = "fleet-v4.62.0"
UPSTREAM_LICENSE_EXPRESSION = "Apache-2.0 OR GPL-2.0-only"
SELECTED_LICENSE_ROUTE = None

MAX_ROWS = 256
MAX_LIMIT = 256

INTERFACE_CATEGORIES = (
    "ethernet",
    "wifi",
    "vpn_tunnel",
    "loopback",
    "virtual_bridge",
    "cellular",
    "unknown",
)
LINK_STATES = ("up", "down", "unknown")
CONNECTIVITY_STATES = (
    "vpn_active",
    "routed",
    "link_up",
    "link_down",
    "loopback_only",
    "unknown",
)

KNOWN_OSQUERY_OSES = frozenset({"linux", "macos", "windows"})
MOBILE_UNSUPPORTED_OSES = frozenset({"ios", "ipados", "android"})
FLEET_API_PREFIX = "/api/v1/fleet/"
ALLOWED_FLEET_PATHS = (
    "/api/v1/fleet/hosts",
    "/api/v1/fleet/hosts/{id}",
    "/api/v1/fleet/teams",
)

# Dispositions
ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
NOT_COLLECTED = "not_collected"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not-yet-verified"
VERSION_GATED = "version_gated"
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"
REJECTED_UNAPPROVED_SCOPE = "rejected_unapproved_scope"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_AUTH = "rejected_auth"
REJECTED_PERMISSION = "rejected_permission"
PROHIBITED_WRITE = "prohibited_write"
PROHIBITED_PROBING = "prohibited_probing"
RETRYABLE_RUNTIME_ERROR = "retryable_runtime_error"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        NOT_COLLECTED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        VERSION_GATED,
        OS_PERMISSION_LIMITED,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        REJECTED_UNAPPROVED_SCOPE,
        REJECTED_UNEXPECTED_RESULT,
        REJECTED_EDITION_GATED,
        REJECTED_AUTH,
        REJECTED_PERMISSION,
        PROHIBITED_WRITE,
        PROHIBITED_PROBING,
        RETRYABLE_RUNTIME_ERROR,
    }
)

SOURCES = frozenset({"osquery-table", "fleet-rest"})
EDITIONS = frozenset({"free", "premium", "n/a"})
CONSENT_OWNERS = frozenset({"tenant", "device-owner"})

TAGS = frozenset(
    {
        "routed-vpn",
        "link-down",
        "denied-interface",
        "address-like-bait",
        "opt-out",
        "phase-gate",
        "prohibited-probing",
        "permission-denied",
        "restricted-column",
        "disallowed-shape",
        "unsupported-os",
        "unverified-os",
        "version-gated",
        "edition-gated",
        "fleet-rest",
        "prohibited-write",
        "empty",
        "malformed",
        "retryable",
        "catalog-isolation",
        "unapproved-scope",
        "scoped-approval",
    }
)
REQUIRED_TAGS = frozenset(
    {
        "routed-vpn",
        "link-down",
        "denied-interface",
        "address-like-bait",
        "opt-out",
        "phase-gate",
        "prohibited-probing",
        "permission-denied",
        "restricted-column",
        "disallowed-shape",
        "unsupported-os",
        "unverified-os",
        "version-gated",
        "edition-gated",
        "fleet-rest",
    }
)

# Fields that are ALWAYS secrets or sensitive credentials/keys.
NETWORK_SECRET_FIELDS = frozenset(
    {
        "password",
        "passphrase",
        "psk",
        "wpa_key",
        "wifi_key",
        "enroll_secret",
        "secret",
        "token",
        "access_token",
        "auth_token",
        "api_key",
        "private_key",
        "tls_key",
        "vpn_key",
        "credential",
        "keychain_secret",
    }
)

# Address, identifier, and topology fields excluded by default.
ADDRESS_AND_IDENTIFIER_FIELDS = frozenset(
    {
        "address",
        "ip",
        "ip_address",
        "ipv4",
        "ipv6",
        "primary_ip",
        "public_ip",
        "private_ip",
        "local_address",
        "remote_address",
        "peer_ip",
        "peer_address",
        "mac",
        "mac_address",
        "primary_mac",
        "hwaddr",
        "bssid",
        "ssid",
        "essid",
        "network_name",
        "wifi_name",
        "gateway",
        "default_gateway",
        "destination",
        "netmask",
        "mask",
        "broadcast",
        "point_to_point",
        "source",
        "source_address",
        "next_hop",
        "subnet",
        "cidr",
        "prefix",
        "dns_server",
        "nameserver",
        "dhcp_server",
        "hostname",
        "interface",
        "friendly_name",
        "device_name",
        "hardware_serial",
        "neighbors",
        "arp_entries",
        "topology_edges",
        "upstream_asn",
        "internet_reachable",
    }
)

# Only coarse interface label may be approved under explicit separate scoped approval;
# raw IP, MAC, SSID, BSSID, gateway, and secrets remain blocked from default projections.
SCOPED_ALLOWED_FIELDS = frozenset({"interface"})

TABLE_SPECS: dict[str, dict[str, Any]] = {
    "interface_details": {
        "spec_path": "specs/interface_details.table",
        "platforms": ("linux", "macos", "windows"),
        "permission": "unprivileged",
        "min_osquery_version": "5.14.1",
        "verified_at_pin": True,
        "default_columns": (
            "enabled",
            "flags",
            "interface",
            "link_speed",
            "mtu",
            "physical_adapter",
            "type",
        ),
    },
    "routes": {
        "spec_path": "specs/routes.table",
        "platforms": ("linux", "macos", "windows"),
        "permission": "unprivileged",
        "min_osquery_version": "5.14.1",
        "verified_at_pin": True,
        "default_columns": ("flags", "interface", "metric", "mtu", "type"),
    },
    "wifi_status": {
        "spec_path": "specs/darwin/wifi_status.table",
        "platforms": ("macos",),
        "permission": "location_services_or_tcc",
        "min_osquery_version": "5.14.1",
        "verified_at_pin": True,
        "default_columns": ("channel", "interface", "mode", "security_type", "transmit_rate"),
    },
    "dns_encrypted_posture": {
        "spec_path": "specs/dns_encrypted_posture.table",
        "platforms": ("linux", "macos", "windows"),
        "permission": "unprivileged",
        "min_osquery_version": "5.16.0",
        "verified_at_pin": False,
        "default_columns": ("doh_enabled", "dot_enabled"),
    },
}

DEFERRED_OR_PROHIBITED_TABLES: dict[str, str] = {
    "interface_addresses": "exposes IP/mask/broadcast addresses excluded by default",
    "arp_cache": "neighbor/LAN topology table, excluded by scope",
    "ndp": "IPv6 neighbor/LAN topology table, excluded by scope",
    "listening_ports": "process/port attribution needs elevated privilege and is out of scope",
    "process_open_sockets": "active socket/off-host connection tracking, excluded by scope",
    "wifi_survey": "nearby SSID/BSSID survey scan, excluded by scope",
    "dns_resolvers": "resolver IP configuration excluded by default",
    "etc_hosts": "raw host-file entries excluded by default",
    "curl": "active off-host HTTP probing is strictly prohibited",
}

_PROBING_KINDS = frozenset(
    {"host-probe", "subnet-scan", "port-scan", "ping", "traceroute", "arp-scan", "active-scan"}
)
_PROBING_REQUEST_KEYS = frozenset(
    {"probe", "probe_type", "targets", "target_hosts", "subnet", "cidr", "ports", "port_range"}
)
_PROBING_FLEET_SUFFIXES = ("/queries/run", "/scripts/run", "/targets", "/live_query")

_SELECT_RE = re.compile(
    r"^SELECT\s+(?P<columns>.+?)\s+FROM\s+(?P<table>[a-z_][a-z0-9_]*)"
    r"(?:\s+LIMIT\s+(?P<limit>[0-9]+))?$",
    re.IGNORECASE | re.DOTALL,
)
_COLUMN_RE = re.compile(
    r"^(?:[a-z_][a-z0-9_]*\.)?(?P<column>[a-z_][a-z0-9_]*)$", re.IGNORECASE
)
_FORBIDDEN_KEYWORDS = (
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
)

_IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?:/\d{1,2})?\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:/\d{1,3})?\b")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
_SEMVER_RE = re.compile(r"^(?:fleet-v)?(?P<maj>\d+)\.(?P<min>\d+)\.(?P<pat>\d+)$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

TOP_LEVEL_FIELDS = frozenset(
    {"synthetic", "schema_version", "pins", "license", "capabilities", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset(
    {
        "id",
        "source",
        "os",
        "opt_in",
        "phase1_gate_passed",
        "include_network_identifiers",
        "edition",
        "request",
        "recorded",
        "expected",
        "tags",
    }
)
CASE_OPTIONAL_FIELDS = frozenset({"scoped_approval", "runtime_versions", "notes"})
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "connectivity_state",
        "routed",
        "vpn_active",
        "category_counts",
        "link_state_counts",
        "redacted_fields",
        "identifiers_emitted",
    }
)


class NetworkDiscoveryError(ValueError):
    """Raised when the fixture, contract, or catalog isolation boundary is violated."""


@dataclass(frozen=True)
class NetworkDiscoveryResult:
    case_id: str
    disposition: str
    source: str
    os: str | None
    surface: str
    connectivity_state: str
    routed: bool | None
    vpn_active: bool | None
    category_counts: dict[str, int]
    link_state_counts: dict[str, int]
    interfaces: tuple[dict[str, Any], ...]
    redacted_fields: tuple[str, ...]
    identifiers_emitted: bool
    scoped_records: tuple[dict[str, Any], ...]
    detail: str | None


def _zero_category_counts() -> dict[str, int]:
    return {cat: 0 for cat in INTERFACE_CATEGORIES}


def _zero_link_counts() -> dict[str, int]:
    return {state: 0 for state in LINK_STATES}


def _fail(where: str, message: str) -> None:
    raise NetworkDiscoveryError(f"{where}: {message}")


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(where, "expected an object")
    return value


def _string_list(value: Any, where: str, *, allow_empty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail(where, "expected a list of strings")
    if not allow_empty and not value:
        _fail(where, "expected a non-empty list of strings")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            _fail(where, "expected non-empty strings")
        result.append(item)
    if len(set(result)) != len(result):
        _fail(where, "duplicate values")
    return tuple(result)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _coerce_int(value: Any) -> int | None:
    if _is_int(value):
        return int(value)
    if isinstance(value, str):
        stripped = value.strip()
        if re.fullmatch(r"-?[0-9]+", stripped):
            return int(stripped)
    return None


def _parse_semver(version: Any) -> tuple[int, int, int] | None:
    if not isinstance(version, str):
        return None
    match = _SEMVER_RE.fullmatch(version.strip())
    if match is None:
        return None
    return (int(match.group("maj")), int(match.group("min")), int(match.group("pat")))


def _contains_address_bait(text: Any) -> bool:
    if not isinstance(text, str):
        return False
    return bool(_IPV4_RE.search(text) or _IPV6_RE.search(text) or _MAC_RE.search(text))


def _scrub_address_bait(text: Any) -> str:
    cleaned = " ".join(str(text).split())[:300]
    cleaned = _MAC_RE.sub("[redacted-mac]", cleaned)
    cleaned = _IPV6_RE.sub("[redacted-ip]", cleaned)
    cleaned = _IPV4_RE.sub("[redacted-ip]", cleaned)
    return cleaned


def capabilities() -> dict[str, Any]:
    """Return the explicit capability, OS/version/permission, and privacy surface."""
    surfaces = [
        {
            "source": "osquery-table",
            "surface": table,
            "spec_path": spec["spec_path"],
            "platforms": list(spec["platforms"]),
            "permission": spec["permission"],
            "min_version": spec["min_osquery_version"],
            "verified_at_pin": spec["verified_at_pin"],
            "default_columns": list(spec["default_columns"]),
            "excluded_by_default": sorted(ADDRESS_AND_IDENTIFIER_FIELDS),
            "restricted_secrets": sorted(NETWORK_SECRET_FIELDS),
        }
        for table, spec in sorted(TABLE_SPECS.items())
    ]
    surfaces.append(
        {
            "source": "fleet-rest",
            "surface": "GET /api/v1/fleet/hosts/{id}",
            "spec_path": "docs/REST API/rest-api.md",
            "platforms": sorted(KNOWN_OSQUERY_OSES),
            "permission": "observer",
            "min_version": "4.62.0",
            "verified_at_pin": True,
            "default_columns": ["connectivity_state", "interface_category", "link_state"],
            "excluded_by_default": sorted(ADDRESS_AND_IDENTIFIER_FIELDS),
            "restricted_secrets": sorted(NETWORK_SECRET_FIELDS),
        }
    )
    return {
        "default_opt_in": False,
        "default_privacy_mode": "minimized",
        "phase_gate": "phase-2-after-passive-inventory",
        "read_only": True,
        "probing_allowed": False,
        "off_host_topology_inferred": False,
        "catalog_target": "user_data",
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "interface_categories": list(INTERFACE_CATEGORIES),
        "connectivity_states": list(CONNECTIVITY_STATES),
        "surfaces": surfaces,
        "deferred_tables": [
            {"table": table, "reason": reason}
            for table, reason in sorted(DEFERRED_OR_PROHIBITED_TABLES.items())
        ],
    }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the network-configuration-discovery fixture from disk."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise NetworkDiscoveryError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise NetworkDiscoveryError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def fixture_digest(path: str | Path) -> str:
    """Return the SHA-256 digest of the fixture bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate a parsed fixture document fail-closed and return it unchanged."""
    fixture = _mapping(document, "fixture")
    keys = set(fixture)
    missing = TOP_LEVEL_FIELDS - keys
    if missing:
        _fail("fixture", f"missing required fields: {sorted(missing)}")
    extra = keys - TOP_LEVEL_FIELDS
    if extra:
        _fail("fixture", f"unknown fields: {sorted(extra)}")
    if fixture["synthetic"] is not True:
        _fail("synthetic", "expected true: fixture must contain synthetic records only")
    if fixture["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")

    pins = _mapping(fixture["pins"], "pins")
    if set(pins) != {"osquery", "fleet"}:
        _fail("pins", "expected exactly osquery and fleet")
    if pins["osquery"] != OSQUERY_PIN:
        _fail("pins.osquery", f"expected {OSQUERY_PIN!r}")
    if pins["fleet"] != FLEET_PIN:
        _fail("pins.fleet", f"expected {FLEET_PIN!r}")

    license_entry = _mapping(fixture["license"], "license")
    if set(license_entry) != {"expression", "selected_route", "vendored_upstream_source"}:
        _fail(
            "license",
            "expected exactly expression, selected_route and vendored_upstream_source",
        )
    if license_entry["expression"] != UPSTREAM_LICENSE_EXPRESSION:
        _fail("license.expression", f"expected {UPSTREAM_LICENSE_EXPRESSION!r}")
    if license_entry["selected_route"] is not None:
        _fail("license.selected_route", "expected null while no source is vendored")
    if license_entry["vendored_upstream_source"] is not False:
        _fail("license.vendored_upstream_source", "expected false")

    if fixture["capabilities"] != capabilities():
        _fail(
            "capabilities",
            "must match e09_wp12_network_configuration_discovery.capabilities()",
        )

    cases = fixture["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "expected a non-empty list")

    ids: set[str] = set()
    tags_seen: set[str] = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        case = _mapping(raw, where)
        case_keys = set(case)
        missing_case = CASE_REQUIRED_FIELDS - case_keys
        if missing_case:
            _fail(where, f"missing required fields: {sorted(missing_case)}")
        extra_case = case_keys - CASE_REQUIRED_FIELDS - CASE_OPTIONAL_FIELDS
        if extra_case:
            _fail(where, f"unknown fields: {sorted(extra_case)}")

        case_id = case["id"]
        if not isinstance(case_id, str) or not _CASE_ID_RE.fullmatch(case_id):
            _fail(f"{where}.id", "expected kebab-case starting with a letter")
        if case_id in ids:
            _fail(where, f"duplicate case id {case_id!r}")
        ids.add(case_id)

        if case["source"] not in SOURCES:
            _fail(f"{where}.source", f"expected one of {sorted(SOURCES)}")
        if case["os"] is not None and (not isinstance(case["os"], str) or not case["os"]):
            _fail(f"{where}.os", "expected null or a non-empty string")
        for bool_field in ("opt_in", "phase1_gate_passed", "include_network_identifiers"):
            if not isinstance(case[bool_field], bool):
                _fail(f"{where}.{bool_field}", "expected a boolean")
        if case["edition"] not in EDITIONS:
            _fail(f"{where}.edition", f"expected one of {sorted(EDITIONS)}")
        _mapping(case["request"], f"{where}.request")

        case_tags = _string_list(case["tags"], f"{where}.tags", allow_empty=False)
        for tag in case_tags:
            if tag not in TAGS:
                _fail(f"{where}.tags", f"unsupported tag {tag!r}")
        tags_seen.update(case_tags)

        expected = _mapping(case["expected"], f"{where}.expected")
        if set(expected) != EXPECTED_FIELDS:
            _fail(f"{where}.expected", f"expected exactly {sorted(EXPECTED_FIELDS)}")
        if expected["disposition"] not in DISPOSITIONS:
            _fail(f"{where}.expected.disposition", "unsupported disposition")
        if expected["connectivity_state"] not in CONNECTIVITY_STATES:
            _fail(f"{where}.expected.connectivity_state", "unsupported connectivity_state")
        for opt_bool in ("routed", "vpn_active"):
            if expected[opt_bool] is not None and not isinstance(expected[opt_bool], bool):
                _fail(f"{where}.expected.{opt_bool}", "expected boolean or null")

        cat_counts = _mapping(expected["category_counts"], f"{where}.expected.category_counts")
        if set(cat_counts) != set(INTERFACE_CATEGORIES):
            _fail(
                f"{where}.expected.category_counts",
                f"expected exactly {list(INTERFACE_CATEGORIES)}",
            )
        for cat in INTERFACE_CATEGORIES:
            val = cat_counts[cat]
            if not _is_int(val) or val < 0:
                _fail(f"{where}.expected.category_counts.{cat}", "expected non-negative int")

        link_counts = _mapping(expected["link_state_counts"], f"{where}.expected.link_state_counts")
        if set(link_counts) != set(LINK_STATES):
            _fail(f"{where}.expected.link_state_counts", f"expected exactly {list(LINK_STATES)}")
        for state in LINK_STATES:
            val = link_counts[state]
            if not _is_int(val) or val < 0:
                _fail(f"{where}.expected.link_state_counts.{state}", "expected non-negative int")
        if sum(cat_counts.values()) != sum(link_counts.values()):
            _fail(
                f"{where}.expected",
                "sum(category_counts) must equal sum(link_state_counts)",
            )

        _string_list(expected["redacted_fields"], f"{where}.expected.redacted_fields")
        if not isinstance(expected["identifiers_emitted"], bool):
            _fail(f"{where}.expected.identifiers_emitted", "expected a boolean")

    uncovered = REQUIRED_TAGS - tags_seen
    if uncovered:
        _fail("cases", f"missing required replay tags: {sorted(uncovered)}")
    return fixture


def _validate_scoped_approval(
    approval: Any,
) -> tuple[bool, tuple[str, ...], str | None]:
    if not isinstance(approval, dict):
        return (
            False,
            (),
            "scoped_approval object is required when include_network_identifiers=true",
        )
    if approval.get("approved") is not True:
        return False, (), "scoped_approval.approved must be true"
    if approval.get("consent_owner") not in CONSENT_OWNERS:
        return False, (), "scoped_approval.consent_owner must be 'tenant' or 'device-owner'"
    approval_id = approval.get("approval_id")
    if not isinstance(approval_id, str) or not approval_id.strip():
        return False, (), "scoped_approval.approval_id must be a non-empty string"
    purpose = approval.get("purpose")
    if not isinstance(purpose, str) or len(purpose.strip()) < 10 or "\n" in purpose:
        return False, (), "scoped_approval.purpose must be a single line of >= 10 chars"
    fields = approval.get("allowed_fields")
    if not isinstance(fields, list) or not fields:
        return False, (), "scoped_approval.allowed_fields must be a non-empty list"
    normalized: list[str] = []
    for item in fields:
        if not isinstance(item, str) or not item.strip():
            return False, (), "scoped_approval.allowed_fields must contain strings"
        col = item.strip().lower()
        if col in NETWORK_SECRET_FIELDS:
            return False, (), f"network secret field {col!r} can never be approved"
        if col in ADDRESS_AND_IDENTIFIER_FIELDS and col not in SCOPED_ALLOWED_FIELDS:
            return (
                False,
                (),
                f"address/SSID/MAC field {col!r} is excluded and cannot be approved here",
            )
        if col not in SCOPED_ALLOWED_FIELDS:
            return False, (), f"field {col!r} is not eligible for scoped approval"
        if col not in normalized:
            normalized.append(col)
    return True, tuple(sorted(normalized)), None


def classify_osquery_error(message: str) -> str:
    """Map a recorded osquery error message to a fail-closed disposition."""
    text = message.lower()
    if "no such table" in text:
        return UNSUPPORTED_FOR_OS
    if any(
        marker in text
        for marker in (
            "permission denied",
            "access is denied",
            "error_access_denied",
            "operation not permitted",
            "not authorized",
            "privilege not held",
            "full disk access",
            "location services",
            "tcc",
        )
    ):
        return OS_PERMISSION_LIMITED
    if any(marker in text for marker in ("timeout", "timed out", "deadline exceeded")):
        return RETRYABLE_RUNTIME_ERROR
    return REJECTED_UNEXPECTED_RESULT


def _check_os_support(
    os_name: Any,
    supported_platforms: tuple[str, ...] | frozenset[str] = KNOWN_OSQUERY_OSES,
) -> tuple[str | None, str | None]:
    if not isinstance(os_name, str) or not os_name.strip():
        return NOT_YET_VERIFIED, "missing operating system cannot be verified"
    normalized = os_name.lower()
    if normalized in MOBILE_UNSUPPORTED_OSES:
        return UNSUPPORTED_FOR_OS, f"no osquery/host network runtime on mobile OS {normalized!r}"
    if normalized not in KNOWN_OSQUERY_OSES:
        return (
            NOT_YET_VERIFIED,
            f"operating system {normalized!r} is not verified for osquery {OSQUERY_PIN}",
        )
    if normalized not in supported_platforms:
        return (
            UNSUPPORTED_FOR_OS,
            f"surface is unsupported on {normalized!r}",
        )
    return None, None


def _check_runtime_versions(
    runtime_versions: Any,
    source: str,
    *,
    min_osquery: str = OSQUERY_PIN,
) -> tuple[bool, str | None]:
    if runtime_versions is None:
        return True, None
    if not isinstance(runtime_versions, Mapping):
        return False, "runtime_versions must be an object"
    if source == "osquery-table":
        ver_raw = runtime_versions.get("osquery")
        if ver_raw is not None:
            parsed = _parse_semver(ver_raw)
            req = _parse_semver(min_osquery)
            if parsed is None or req is None or parsed < req:
                return (
                    False,
                    f"osquery runtime {ver_raw!r} does not satisfy minimum {min_osquery!r}",
                )
    if source == "fleet-rest":
        fleet_raw = runtime_versions.get("fleet")
        if fleet_raw is not None:
            parsed_fleet = _parse_semver(fleet_raw)
            req_fleet = _parse_semver(FLEET_PIN)
            if parsed_fleet is None or req_fleet is None or parsed_fleet < req_fleet:
                return (
                    False,
                    f"fleet runtime {fleet_raw!r} does not satisfy minimum {FLEET_PIN!r}",
                )
    return True, None


def _check_probing_request(request: Mapping[str, Any], source: str) -> str | None:
    kind = str(request.get("kind", "")).strip().lower()
    if kind in _PROBING_KINDS:
        return f"active network probing kind {kind!r} is strictly prohibited"
    for key in _PROBING_REQUEST_KEYS:
        if key in request and request[key] not in (None, False, "", []):
            return f"probing request parameter {key!r} is strictly prohibited"
    if source == "fleet-rest":
        path = str(request.get("path", "")).lower()
        if any(suffix in path for suffix in _PROBING_FLEET_SUFFIXES):
            return f"active Fleet query/script/target probing path {path!r} is prohibited"
    return None


def _evaluate_network_sql(
    sql: Any,
    os_name: Any,
    *,
    include_identifiers: bool,
    approved_columns: tuple[str, ...],
    runtime_versions: Any,
) -> tuple[str, str | None, tuple[str, ...], str]:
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
        return REJECTED_QUERY_SHAPE, None, (), "exactly one statement is allowed"
    for keyword in _FORBIDDEN_KEYWORDS:
        if re.search(rf"\b{keyword}\b", statement, re.IGNORECASE):
            return REJECTED_QUERY_SHAPE, None, (), f"keyword {keyword} is not allowed"
    if len(re.findall(r"\bSELECT\b", statement, re.IGNORECASE)) != 1:
        return REJECTED_QUERY_SHAPE, None, (), "exactly one SELECT is allowed"

    match = _SELECT_RE.fullmatch(statement)
    if match is None:
        return (
            REJECTED_QUERY_SHAPE,
            None,
            (),
            "expected SELECT <columns> FROM <table> [LIMIT n]",
        )
    table = match.group("table").lower()
    if table in DEFERRED_OR_PROHIBITED_TABLES:
        return (
            NOT_COLLECTED,
            table,
            (),
            f"table {table!r} is excluded: {DEFERRED_OR_PROHIBITED_TABLES[table]}",
        )
    spec = TABLE_SPECS.get(table)
    if spec is None:
        return REJECTED_QUERY_SHAPE, table, (), f"table {table!r} is not in allowlist"

    os_disp, os_detail = _check_os_support(os_name, spec["platforms"])
    if os_disp is not None:
        return os_disp, table, (), os_detail or ""

    if not spec["verified_at_pin"]:
        return (
            VERSION_GATED,
            table,
            (),
            f"table {table!r} requires osquery>={spec['min_osquery_version']} (unverified at {OSQUERY_PIN})",
        )
    ver_ok, ver_detail = _check_runtime_versions(
        runtime_versions,
        "osquery-table",
        min_osquery=spec["min_osquery_version"],
    )
    if not ver_ok:
        return VERSION_GATED, table, (), ver_detail or "osquery runtime version gated"

    limit = match.group("limit")
    if limit is not None and (int(limit) < 1 or int(limit) > MAX_LIMIT):
        return (
            REJECTED_QUERY_SHAPE,
            table,
            (),
            f"LIMIT {limit} must be between 1 and {MAX_LIMIT}",
        )

    allowed_default = set(spec["default_columns"])
    allowed_scoped = set(approved_columns) if include_identifiers else set()
    columns: list[str] = []
    seen: set[str] = set()
    for part in match.group("columns").split(","):
        col_match = _COLUMN_RE.fullmatch(part.strip())
        if col_match is None:
            return (
                REJECTED_QUERY_SHAPE,
                table,
                (),
                "each projected column must be a bare column name",
            )
        col = col_match.group("column").lower()
        if col in seen:
            return REJECTED_QUERY_SHAPE, table, (), f"column {col!r} selected twice"
        seen.add(col)
        if col in NETWORK_SECRET_FIELDS:
            return (
                REJECTED_RESTRICTED_COLUMN,
                table,
                (),
                f"network secret column {col!r} is never collected",
            )
        if col in ADDRESS_AND_IDENTIFIER_FIELDS and col not in allowed_default:
            if col not in allowed_scoped:
                return (
                    REJECTED_RESTRICTED_COLUMN,
                    table,
                    (),
                    f"address/MAC/SSID column {col!r} is excluded by default",
                )
        elif col not in allowed_default and col not in allowed_scoped:
            return (
                REJECTED_QUERY_SHAPE,
                table,
                (),
                f"column {col!r} is not allowlisted on {table!r}",
            )
        columns.append(col)
    if not columns:
        return REJECTED_QUERY_SHAPE, table, (), "at least one column is required"
    return ACCEPTED, table, tuple(columns), "approved read-only statement"


def observer_request_allowed(method: Any, path: Any) -> tuple[bool, str]:
    """Check whether a Fleet REST call respects the read-only Observer boundary."""
    if not isinstance(method, str) or method.upper() != "GET":
        return False, "only GET requests are permitted for Fleet Observer"
    if not isinstance(path, str) or not path.startswith(FLEET_API_PREFIX):
        return False, f"path must start with {FLEET_API_PREFIX!r}"
    if ".." in path or "://" in path:
        return False, "path traversal or external scheme is not allowed"
    return True, "allowed read-only Observer request"


def _classify_fleet_http_status(status_code: int) -> str:
    mapping = {
        401: REJECTED_AUTH,
        402: REJECTED_EDITION_GATED,
        403: REJECTED_PERMISSION,
        429: RETRYABLE_RUNTIME_ERROR,
        502: RETRYABLE_RUNTIME_ERROR,
        503: RETRYABLE_RUNTIME_ERROR,
        504: RETRYABLE_RUNTIME_ERROR,
    }
    return mapping.get(status_code, REJECTED_UNEXPECTED_RESULT)


def _row_permission_denied(row: Mapping[str, Any]) -> bool:
    if row.get("permission_denied") is True or row.get("denied") is True:
        return True
    status = str(row.get("status", "")).strip().lower()
    if status in {"permission_denied", "denied", "access_denied", "tcc_denied"}:
        return True
    err = row.get("error")
    if isinstance(err, str) and classify_osquery_error(err) == OS_PERMISSION_LIMITED:
        return True
    return False


def _classify_interface_category(row: Mapping[str, Any]) -> str:
    explicit_cat = row.get("category") or row.get("interface_category")
    if isinstance(explicit_cat, str) and not _contains_address_bait(explicit_cat):
        norm = explicit_cat.strip().lower()
        if norm in INTERFACE_CATEGORIES:
            return norm

    iface_raw = row.get("interface")
    iface = (
        iface_raw.strip().lower()
        if isinstance(iface_raw, str) and not _contains_address_bait(iface_raw)
        else ""
    )
    type_raw = row.get("type")
    iface_type = (
        type_raw.strip().lower()
        if isinstance(type_raw, str) and not _contains_address_bait(type_raw)
        else ""
    )

    if iface_type == "loopback" or iface == "lo" or iface.startswith("lo0") or re.fullmatch(r"lo[0-9]*", iface):
        return "loopback"
    if (
        iface_type in {"tunnel", "vpn", "wireguard", "ppp", "utun"}
        or iface.startswith(("utun", "tun", "tap", "wg", "ppp", "ipsec", "tailscale", "zt", "vpn"))
    ):
        return "vpn_tunnel"
    if (
        iface_type in {"wifi", "wireless", "802.11", "ieee80211", "station", "infrastructure"}
        or iface.startswith(("wlan", "wlp", "wlo", "wifi", "wi-fi", "airport"))
        or "mode" in row
        or "security_type" in row
    ):
        return "wifi"
    if (
        iface_type in {"cellular", "wwan", "lte", "5g"}
        or iface.startswith(("wwan", "rmnet", "pdp_ip", "cell"))
    ):
        return "cellular"
    if (
        iface_type in {"bridge", "virtual", "veth"}
        or iface.startswith(("docker", "br-", "veth", "virbr", "vmnet", "bridge", "vboxnet", "vethernet"))
    ):
        return "virtual_bridge"
    if (
        iface_type in {"ethernet", "wired", "6", "ethernetcsmacd"}
        or iface.startswith(("eth", "enp", "eno", "ens", "em"))
        or (iface.startswith("en") and iface[2:].isdigit())
    ):
        return "ethernet"
    if row.get("physical_adapter") in {1, True, "1"} and iface_type not in {"unknown", ""}:
        return "ethernet"
    return "unknown"


def _classify_link_state(row: Mapping[str, Any], surface: str) -> str:
    explicit = row.get("link_state") or row.get("oper_state")
    if isinstance(explicit, str):
        norm = explicit.strip().lower()
        if norm in {"up", "down"}:
            return norm
    link_up = row.get("link_up")
    if isinstance(link_up, bool):
        return "up" if link_up else "down"
    enabled = row.get("enabled")
    if enabled in {0, False, "0"}:
        return "down"
    if enabled in {1, True, "1"}:
        speed = _coerce_int(row.get("link_speed"))
        if speed is not None and speed == 0:
            return "down"
        return "up"
    if surface == "routes":
        rtype = str(row.get("type", "")).strip().lower()
        if rtype in {"gateway", "unicast", "default", "local", "remote", "vpn"}:
            return "up"
    if surface == "wifi_status":
        mode = str(row.get("mode", "")).strip().lower()
        if mode in {"off", "disabled", "disconnected"}:
            return "down"
        if mode in {"station", "client", "infrastructure"} or (
            (_coerce_int(row.get("transmit_rate")) or 0) > 0
        ):
            return "up"
    return "unknown"


def _classify_admin_enabled(row: Mapping[str, Any]) -> bool | None:
    enabled = row.get("enabled")
    if enabled in {1, True, "1"}:
        return True
    if enabled in {0, False, "0"}:
        return False
    return None


def _collect_redacted_fields(
    row: Mapping[str, Any],
    *,
    include_identifiers: bool,
    approved_set: set[str],
    redacted: set[str],
) -> None:
    for raw_key, raw_val in row.items():
        key_lower = str(raw_key).lower()
        if key_lower in NETWORK_SECRET_FIELDS:
            redacted.add(key_lower)
            continue
        if include_identifiers and key_lower in approved_set:
            if _contains_address_bait(raw_val):
                redacted.add(key_lower)
            continue
        if key_lower in ADDRESS_AND_IDENTIFIER_FIELDS:
            redacted.add(key_lower)
            continue
        if isinstance(raw_val, str) and _contains_address_bait(raw_val):
            redacted.add(key_lower)


def _derive_connectivity(
    interfaces: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    surface: str,
) -> tuple[str, bool | None, bool | None]:
    if not interfaces:
        return "unknown", None, None

    all_denied_or_unknown = all(
        item["permission_state"] == "denied" or item["link_state"] == "unknown"
        for item in interfaces
    )
    if all_denied_or_unknown:
        return "unknown", None, None

    has_denied_or_unknown = any(
        item["permission_state"] == "denied" or item["link_state"] == "unknown"
        for item in interfaces
    )
    up_non_loopback = [
        item
        for item in interfaces
        if item["category"] != "loopback" and item["link_state"] == "up"
    ]
    down_non_loopback = [
        item
        for item in interfaces
        if item["category"] != "loopback" and item["link_state"] == "down"
    ]
    up_vpn = any(
        item["category"] == "vpn_tunnel" and item["link_state"] == "up"
        for item in interfaces
    )
    up_loopback = any(
        item["category"] == "loopback" and item["link_state"] == "up"
        for item in interfaces
    )

    route_signal_true = any(
        not _row_permission_denied(row)
        and (
            row.get("routed") is True
            or row.get("default_route_present") is True
            or (
                surface == "routes"
                and str(row.get("type", "")).strip().lower()
                in {"gateway", "unicast", "default", "vpn"}
            )
        )
        for row in rows
    )
    route_signal_false = any(
        not _row_permission_denied(row)
        and (row.get("routed") is False or row.get("default_route_present") is False)
        for row in rows
    )

    if up_vpn:
        routed = False if route_signal_false else True
        return "vpn_active", routed, True
    if route_signal_true and up_non_loopback:
        return "routed", True, False
    if not up_non_loopback and down_non_loopback and not has_denied_or_unknown:
        return "link_down", False, False
    if up_loopback and not up_non_loopback and not down_non_loopback and not has_denied_or_unknown:
        return "loopback_only", False, False
    if up_non_loopback and not has_denied_or_unknown:
        routed_val = True if route_signal_true else (False if route_signal_false else None)
        state = "routed" if routed_val is True else "link_up"
        return state, routed_val, False
    return "unknown", None, (False if not has_denied_or_unknown else None)


def _summarize_rows(
    case_id: str,
    source: str,
    os_name: str,
    surface: str,
    rows: list[dict[str, Any]],
    *,
    include_identifiers: bool,
    approved_columns: tuple[str, ...],
) -> NetworkDiscoveryResult:
    if not rows:
        return NetworkDiscoveryResult(
            case_id=case_id,
            disposition=ACCEPTED_EMPTY,
            source=source,
            os=os_name,
            surface=surface,
            connectivity_state="unknown",
            routed=None,
            vpn_active=None,
            category_counts=_zero_category_counts(),
            link_state_counts=_zero_link_counts(),
            interfaces=(),
            redacted_fields=(),
            identifiers_emitted=False,
            scoped_records=(),
            detail="empty result set",
        )

    truncated = len(rows) > MAX_ROWS
    bounded = rows[:MAX_ROWS]
    category_counts = _zero_category_counts()
    link_counts = _zero_link_counts()
    redacted: set[str] = set()
    projected_interfaces: list[dict[str, Any]] = []
    scoped_records: list[dict[str, Any]] = []
    approved_set = set(approved_columns) if include_identifiers else set()

    denied_count = 0
    for row in bounded:
        _collect_redacted_fields(
            row,
            include_identifiers=include_identifiers,
            approved_set=approved_set,
            redacted=redacted,
        )
        if _row_permission_denied(row):
            denied_count += 1
            entry = {
                "category": "unknown",
                "link_state": "unknown",
                "admin_enabled": None,
                "mtu": None,
                "permission_state": "denied",
            }
            category_counts["unknown"] += 1
            link_counts["unknown"] += 1
            projected_interfaces.append(entry)
            continue

        category = _classify_interface_category(row)
        link_state = _classify_link_state(row, surface)
        admin_enabled = _classify_admin_enabled(row)
        mtu_val = _coerce_int(row.get("mtu"))
        mtu = mtu_val if (mtu_val is not None and mtu_val > 0) else None
        entry = {
            "category": category,
            "link_state": link_state,
            "admin_enabled": admin_enabled,
            "mtu": mtu,
            "permission_state": "unknown" if link_state == "unknown" and category == "unknown" else "granted",
        }
        category_counts[category] += 1
        link_counts[link_state] += 1
        projected_interfaces.append(entry)

        if include_identifiers:
            scoped_row = dict(entry)
            for col in approved_set:
                val = row.get(col)
                if isinstance(val, str) and not _contains_address_bait(val):
                    scoped_row[col] = val
            scoped_records.append(scoped_row)

    connectivity_state, routed, vpn_active = _derive_connectivity(
        projected_interfaces, bounded, surface
    )

    reasons: list[str] = []
    if denied_count > 0:
        reasons.append(f"denied_interfaces:{denied_count}")
    if link_counts["unknown"] > denied_count:
        reasons.append(f"unknown_link_state:{link_counts['unknown'] - denied_count}")
    if category_counts["unknown"] > denied_count:
        reasons.append(f"unknown_category:{category_counts['unknown'] - denied_count}")
    if truncated:
        reasons.append("row_limit")

    disposition = ACCEPTED_PARTIAL if reasons else ACCEPTED
    return NetworkDiscoveryResult(
        case_id=case_id,
        disposition=disposition,
        source=source,
        os=os_name,
        surface=surface,
        connectivity_state=connectivity_state,
        routed=routed,
        vpn_active=vpn_active,
        category_counts=category_counts,
        link_state_counts=link_counts,
        interfaces=tuple(projected_interfaces),
        redacted_fields=tuple(sorted(redacted)),
        identifiers_emitted=bool(include_identifiers and scoped_records),
        scoped_records=tuple(scoped_records) if include_identifiers else (),
        detail="; ".join(reasons) or None,
    )


def _payload_error(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    status = payload.get("status")
    if _is_int(status) and status != 0:
        msg = payload.get("message") or payload.get("error") or f"osquery status {status}"
        return str(msg)
    if (
        "error" in payload
        and "rows" not in payload
        and "columns" not in payload
        and "snapshot" not in payload
        and "host" not in payload
        and "hosts" not in payload
    ):
        return str(payload["error"])
    return None


def _extract_osquery_rows(payload: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if isinstance(payload, list):
        if all(isinstance(row, dict) for row in payload):
            return payload, None
        return None, "sandbox JSON must be a list of row objects"
    if isinstance(payload, dict):
        rows = payload.get("rows")
        if isinstance(rows, list):
            if all(isinstance(row, dict) for row in rows):
                return rows, None
            return None, "recorded rows must be objects"
        columns = payload.get("columns")
        if isinstance(columns, dict):
            return [columns], None
        snapshot = payload.get("snapshot")
        if isinstance(snapshot, list) and all(isinstance(row, dict) for row in snapshot):
            return snapshot, None
    return None, "recorded payload is not a recognized osquery result shape"


def _extract_fleet_rows(body: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(body, dict):
        return None, "HTTP 200 response missing body object"

    def _from_host(host: Mapping[str, Any]) -> list[dict[str, Any]] | None:
        raw_ifaces = host.get("network_interfaces")
        if raw_ifaces is not None:
            if not isinstance(raw_ifaces, list) or not all(
                isinstance(item, dict) for item in raw_ifaces
            ):
                return None
            # Propagate host-level address-like bait keys onto rows so they are redacted.
            host_bait = {
                k: v
                for k, v in host.items()
                if str(k).lower() in ADDRESS_AND_IDENTIFIER_FIELDS
                or str(k).lower() in NETWORK_SECRET_FIELDS
            }
            if not raw_ifaces:
                return []
            merged: list[dict[str, Any]] = []
            for item in raw_ifaces:
                combined = dict(host_bait)
                combined.update(item)
                merged.append(combined)
            return merged
        return None

    if "host" in body and isinstance(body["host"], dict):
        rows = _from_host(body["host"])
        if rows is None:
            return None, "host entry missing valid network_interfaces list"
        return rows, None
    if "hosts" in body and isinstance(body["hosts"], list):
        collected: list[dict[str, Any]] = []
        for host in body["hosts"]:
            if not isinstance(host, dict):
                return None, "hosts entry must be an object"
            rows = _from_host(host)
            if rows is None:
                return None, "host entry missing valid network_interfaces list"
            collected.extend(rows)
        return collected, None
    return None, "response missing host or hosts"


def collect(case: Mapping[str, Any]) -> NetworkDiscoveryResult:
    """Evaluate one synthetic network-configuration-discovery case fail-closed."""
    case_id = str(case.get("id", ""))
    source = str(case.get("source", ""))
    os_name = case.get("os")
    request = case.get("request") if isinstance(case.get("request"), dict) else {}
    runtime_versions = case.get("runtime_versions")

    surface_hint = (
        str(request.get("path", "fleet-rest"))
        if source == "fleet-rest"
        else "network_configuration"
    )

    def _refuse(
        disposition: str,
        detail: str,
        surface: str = surface_hint,
    ) -> NetworkDiscoveryResult:
        return NetworkDiscoveryResult(
            case_id=case_id,
            disposition=disposition,
            source=source,
            os=os_name if isinstance(os_name, str) else None,
            surface=surface,
            connectivity_state="unknown",
            routed=None,
            vpn_active=None,
            category_counts=_zero_category_counts(),
            link_state_counts=_zero_link_counts(),
            interfaces=(),
            redacted_fields=(),
            identifiers_emitted=False,
            scoped_records=(),
            detail=_scrub_address_bait(detail),
        )

    # Gate 1: Explicit consent opt-in & Phase 1 passive inventory gate
    if case.get("opt_in") is not True:
        return _refuse(
            NOT_COLLECTED,
            "network configuration discovery is disabled by default (opt-in required)",
        )
    if case.get("phase1_gate_passed") is not True:
        return _refuse(NOT_COLLECTED, "phase 1 passive inventory gate has not passed")

    # Gate 2: Reject any host, subnet, or port probing attempt immediately
    probe_err = _check_probing_request(request, source)
    if probe_err is not None:
        return _refuse(PROHIBITED_PROBING, probe_err)

    # Gate 3: Privacy minimization & separate scoped approval check
    include_identifiers = case.get("include_network_identifiers") is True
    approved_columns: tuple[str, ...] = ()
    if include_identifiers:
        valid_approval, approved_columns, approval_err = _validate_scoped_approval(
            case.get("scoped_approval")
        )
        if not valid_approval:
            assert approval_err is not None
            if "secret" in approval_err or "address" in approval_err:
                return _refuse(REJECTED_RESTRICTED_COLUMN, approval_err)
            return _refuse(REJECTED_UNAPPROVED_SCOPE, approval_err)

    payload = case.get("recorded")

    if source == "osquery-table":
        decision, table, _, sql_detail = _evaluate_network_sql(
            request.get("query"),
            os_name,
            include_identifiers=include_identifiers,
            approved_columns=approved_columns,
            runtime_versions=runtime_versions,
        )
        surface = table or "network_configuration"
        if decision != ACCEPTED:
            return _refuse(decision, sql_detail, surface=surface)
        assert isinstance(os_name, str)
        err = _payload_error(payload)
        if err is not None:
            return _refuse(classify_osquery_error(err), err, surface=surface)
        rows, malformed = _extract_osquery_rows(payload)
        if rows is None:
            return _refuse(
                REJECTED_UNEXPECTED_RESULT,
                malformed or "malformed payload",
                surface=surface,
            )
        return _summarize_rows(
            case_id,
            source,
            os_name.lower(),
            surface,
            rows,
            include_identifiers=include_identifiers,
            approved_columns=approved_columns,
        )

    if source == "fleet-rest":
        method = request.get("method")
        path = request.get("path")
        ok, boundary_msg = observer_request_allowed(method, path)
        if not ok:
            return _refuse(PROHIBITED_WRITE, boundary_msg, surface=str(path or "fleet-rest"))
        assert isinstance(path, str)
        edition = case.get("edition")
        if edition == "free" and ("team_id=" in path or "/teams" in path):
            return _refuse(
                REJECTED_EDITION_GATED,
                "team-scoped Fleet endpoints require Fleet Premium",
                surface=path,
            )
        os_disp, os_detail = _check_os_support(os_name)
        if os_disp is not None:
            return _refuse(os_disp, os_detail or "unsupported OS", surface=path)
        assert isinstance(os_name, str)
        ver_ok, ver_detail = _check_runtime_versions(runtime_versions, source)
        if not ver_ok:
            return _refuse(VERSION_GATED, ver_detail or "fleet runtime version gated", surface=path)
        if not isinstance(payload, dict):
            return _refuse(
                REJECTED_UNEXPECTED_RESULT,
                "expected mock REST response object",
                surface=path,
            )
        status_code = payload.get("status_code")
        if not _is_int(status_code):
            return _refuse(
                REJECTED_UNEXPECTED_RESULT,
                "missing integer HTTP status_code",
                surface=path,
            )
        if status_code != 200:
            return _refuse(
                _classify_fleet_http_status(status_code),
                str(payload.get("error") or f"HTTP {status_code}"),
                surface=path,
            )
        rows, body_err = _extract_fleet_rows(payload.get("body"))
        if rows is None:
            return _refuse(
                REJECTED_UNEXPECTED_RESULT,
                body_err or "unexpected REST body",
                surface=path,
            )
        return _summarize_rows(
            case_id,
            source,
            os_name.lower(),
            path,
            rows,
            include_identifiers=include_identifiers,
            approved_columns=approved_columns,
        )

    return _refuse(REJECTED_UNEXPECTED_RESULT, f"unknown source {source!r}")


def replay(fixture: Mapping[str, Any]) -> tuple[NetworkDiscoveryResult, ...]:
    """Replay every case in a validated fixture."""
    return tuple(collect(case) for case in fixture["cases"])


def ensure_catalog_blocked(target_collection: str, payload: Any) -> str:
    """Block raw network fixtures and unit observations from public catalogs.

    PostgreSQL separates ``user_data``, ``hardware_catalog``, and
    ``software_catalog``. Unit-specific network configuration observations and
    raw fixtures must stay strictly inside ``user_data``.
    """
    if target_collection in {"hardware_catalog", "software_catalog"}:
        raise NetworkDiscoveryError(
            f"raw fixtures and unit network records are blocked from public catalog {target_collection!r}"
        )
    if target_collection != "user_data":
        raise NetworkDiscoveryError(f"unsupported target collection {target_collection!r}")
    if isinstance(payload, Mapping) and payload.get("catalog_id") is not None:
        raise NetworkDiscoveryError("network configuration observation must keep catalog_id=None")
    return "user_data"


def build_observation(
    result: NetworkDiscoveryResult,
    *,
    source_id: str,
    device_id: str,
    observation_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
) -> dict[str, Any]:
    """Wrap one network-configuration result in UAD observation envelope v1.

    All unit-specific network configuration records stay in ``user_data`` with
    ``catalog_id = None`` and ``match_confidence = None``. Missing permissions
    remain ``unknown``. Never emits IP, MAC, SSID, or topology details.
    """
    observable_dispositions = {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        OS_PERMISSION_LIMITED,
        REJECTED_PERMISSION,
        VERSION_GATED,
    }
    if result.disposition not in observable_dispositions:
        raise NetworkDiscoveryError(
            f"case {result.case_id}: cannot build observation for refusal {result.disposition}"
        )
    if result.identifiers_emitted:
        raise NetworkDiscoveryError(
            f"case {result.case_id}: default observation envelope forbids identifier emission"
        )
    for name, value in (
        ("source_id", source_id),
        ("device_id", device_id),
        ("observation_id", observation_id),
    ):
        if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
            raise NetworkDiscoveryError(f"{name} must be a lowercase UUID")
    for name, value in (
        ("observed_at", observed_at),
        ("ingested_at", ingested_at),
        ("collector_version", collector_version),
    ):
        if not isinstance(value, str) or not value:
            raise NetworkDiscoveryError(f"{name} must be a non-empty string")

    raw_summary = {
        "source": result.source,
        "os": result.os,
        "surface": result.surface,
        "row_count": sum(result.category_counts.values()),
        "redacted_fields": list(result.redacted_fields),
        "identifiers_emitted": False,
    }
    normalized_summary = {
        "collection": "user_data",
        "record_type": "network_configuration_summary",
        "os": result.os,
        "connectivity_state": result.connectivity_state,
        "routed": result.routed,
        "vpn_active": result.vpn_active,
        "category_counts": dict(result.category_counts),
        "link_state_counts": dict(result.link_state_counts),
        "interfaces": list(result.interfaces),
        "identifiers_emitted": False,
    }
    digest = hashlib.sha256(
        json.dumps(normalized_summary, sort_keys=True).encode("utf-8")
    ).hexdigest()[:16]

    total = sum(result.category_counts.values())
    if result.disposition in {OS_PERMISSION_LIMITED, REJECTED_PERMISSION, VERSION_GATED} or (
        total > 0 and result.link_state_counts["unknown"] == total
    ):
        quality_state = "unknown"
    elif result.disposition == ACCEPTED_PARTIAL or result.link_state_counts["unknown"] > 0:
        quality_state = "partial"
    else:
        quality_state = "observed"

    quality_reasons = (
        [result.detail]
        if result.detail and quality_state in {"partial", "unknown"}
        else []
    )

    observation = {
        "source_id": source_id,
        "source_record_id": f"{result.source}:netconfig:{digest}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "schema_version": SCHEMA_VERSION,
        "collector_version": collector_version,
        "raw_value": raw_summary,
        "normalized_value": normalized_summary,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": quality_state, "reasons": quality_reasons},
    }
    ensure_catalog_blocked("user_data", observation)
    return observation


def render_capability_table() -> str:
    """Render the supported network-configuration surfaces as Markdown."""
    caps = capabilities()
    lines = [
        "| source | surface | spec path | platforms | permission | min version | verified at pin | default columns |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for entry in caps["surfaces"]:
        lines.append(
            "| `{source}` | `{surface}` | `{spec}` | {platforms} | {perm} | {min_ver} | {verified} | {cols} |".format(
                source=entry["source"],
                surface=entry["surface"],
                spec=entry["spec_path"],
                platforms=", ".join(entry["platforms"]),
                perm=entry["permission"],
                min_ver=entry["min_version"],
                verified="yes" if entry["verified_at_pin"] else "no (version-gated)",
                cols=", ".join(f"`{c}`" for c in entry["default_columns"]),
            )
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases and expected dispositions/states as Markdown."""
    lines = [
        "| case | source | OS | expected disposition | connectivity state | redacted fields |",
        "|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        exp = case["expected"]
        redacted = ", ".join(f"`{f}`" for f in exp["redacted_fields"]) or "none"
        lines.append(
            f"| `{case['id']}` | {case['source']} | {case['os'] or 'none'} | "
            f"{exp['disposition']} | {exp['connectivity_state']} | {redacted} |"
        )
    return "\n".join(lines)
