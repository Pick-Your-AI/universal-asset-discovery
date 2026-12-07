"""Policy, capability matrix, unit typing, and boundary guards for hardware inventory.

Stdlib only (Python 3.12+). Phase 2 passive collector policy operating strictly
after the Phase 1 passive inventory gate. Executes zero network, socket,
filesystem, or osquery runtime operations.

Key invariants:
- Upstream pins: Fleet ``fleet-v4.62.0`` and osquery ``5.14.1`` with zero
  vendored upstream code (``SELECTED_LICENSE_ROUTE = None``).
- Capability is version-, edition-, OS-, and permission-specific.
- Typed units are enforced explicitly (``bytes``, ``cores``, ``sockets``,
  ``bits``, ``MHz``); missing, sentinel, and incompatible values remain
  explicit and are never fabricated or coerced.
- Prohibited raw asset identifiers (physical/board/chassis/CPU serials,
  asset tags, MAC/IP addresses, secrets) are excluded before persistence and
  separated from allowed hardware product identifiers.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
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
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"

FLEET_LICENSE_EXPRESSION = "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary"
OSQUERY_LICENSE_EXPRESSION = "Apache-2.0 OR GPL-2.0-only"
SELECTED_LICENSE_ROUTE = None
VENDORS_UPSTREAM_SOURCE = False

FLEET_API_PREFIX = "/api/v1/fleet/"
READ_ONLY_METHOD = "GET"
ALLOWED_READ_ONLY_ROLES = frozenset({"observer", "observer_plus"})
ALLOWED_EDITIONS = frozenset({"free", "premium", "n/a"})
ALLOWED_PERMISSIONS = frozenset({"observer", "observer_plus", "unprivileged", "root", "system"})

KNOWN_OSES = frozenset({"linux", "macos", "windows"})
UNSUPPORTED_MOBILE_OSES = frozenset({"android", "ios", "ipados"})
UNVERIFIED_OSES = frozenset({"freebsd", "openbsd", "netbsd"})

CASE_KINDS = frozenset({"fleet-mock-rest", "osquery-recorded", "hybrid-recorded"})
MAX_ROWS = 100
MAX_LIMIT = 100
MAX_RETRIES_CEILING = 3
RETRY_AFTER_CAP_SECONDS = 300

# Dispositions
ACCEPTED = "accepted"
ACCEPTED_EMPTY = "accepted_empty"
ACCEPTED_PARTIAL = "accepted_partial"
QUARANTINED = "quarantined"
NOT_COLLECTED = "not_collected"
VERSION_GATED = "version_gated"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not-yet-verified"
OS_PERMISSION_LIMITED = "os_permission_limited"
REJECTED_GATE_NOT_MET = "rejected_gate_not_met"
REJECTED_NOT_APPROVED = "rejected_not_approved"
REJECTED_CREDENTIALS_MISSING = "rejected_credentials_missing"
REJECTED_INSECURE_TRANSPORT = "rejected_insecure_transport"
REJECTED_TLS_ERROR = "rejected_tls_error"
REJECTED_ORG_SCOPE = "rejected_org_scope"
REJECTED_NON_READONLY_IDENTITY = "rejected_non_readonly_identity"
REJECTED_AUTH = "rejected_auth"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_PERMISSION = "rejected_permission"
REJECTED_REDIRECT = "rejected_redirect"
PROHIBITED_WRITE = "prohibited_write"
REJECTED_ENDPOINT = "rejected_endpoint"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"
RETRYABLE_RATE_LIMITED = "retryable_rate_limited"
RETRYABLE_UPSTREAM_ERROR = "retryable_upstream_error"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        QUARANTINED,
        NOT_COLLECTED,
        VERSION_GATED,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        OS_PERMISSION_LIMITED,
        REJECTED_GATE_NOT_MET,
        REJECTED_NOT_APPROVED,
        REJECTED_CREDENTIALS_MISSING,
        REJECTED_INSECURE_TRANSPORT,
        REJECTED_TLS_ERROR,
        REJECTED_ORG_SCOPE,
        REJECTED_NON_READONLY_IDENTITY,
        REJECTED_AUTH,
        REJECTED_EDITION_GATED,
        REJECTED_PERMISSION,
        REJECTED_REDIRECT,
        PROHIBITED_WRITE,
        REJECTED_ENDPOINT,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        REJECTED_UNEXPECTED_RESULT,
        RETRYABLE_RATE_LIMITED,
        RETRYABLE_UPSTREAM_ERROR,
    }
)

OBSERVABLE_DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_EMPTY,
        ACCEPTED_PARTIAL,
        QUARANTINED,
        VERSION_GATED,
        OS_PERMISSION_LIMITED,
    }
)

FACT_VERIFICATION_STATES = frozenset(
    {"verified", "unverified", "unknown", "conflicting", "version_gated"}
)
FIELD_STATUSES = frozenset(
    {
        "present",
        "missing",
        "null",
        "omitted",
        "sentinel",
        "incompatible",
        "excluded",
        "conflicting",
        "version_gated",
    }
)

REQUIRED_TAGS = frozenset(
    {
        "allowed",
        "missing-cpu-model",
        "sku-mismatch",
        "partial-hardware",
        "serial-column-excluded",
        "device-quarantine",
        "phase1-gate",
        "scope-mismatch",
        "edition-gate",
        "os-gate",
        "permission-denied",
        "version-gate",
        "prohibited-write",
        "disallowed-shape",
        "restricted-column",
    }
)
ALLOWED_TAGS = REQUIRED_TAGS | frozenset(
    {
        "fleet-rest",
        "osquery-recorded",
        "hybrid-recorded",
        "pci-devices",
        "empty",
        "malformed",
        "retryable",
        "auth-401",
        "redirect-rejected",
        "typed-units",
    }
)

# Prohibited raw asset identifiers and secrets excluded before persistence.
PROHIBITED_RAW_ASSET_FIELDS = frozenset(
    {
        "hardware_serial",
        "board_serial",
        "chassis_serial",
        "system_serial",
        "system_serial_number",
        "chassis_serial_number",
        "cpu_serial",
        "processor_serial_number",
        "memory_serial_number",
        "serial_number",
        "unit_serial",
        "physical_serial",
        "asset_tag",
        "chassis_asset_tag",
        "identifying_number",
        "primary_mac",
        "mac_address",
        "mac_addr",
        "primary_ip",
        "ip_address",
        "ip_addr",
        "enroll_secret",
        "enroll_secrets",
        "token",
        "api_token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "password",
        "private_key",
        "authorization",
        "raw_headers",
    }
)
PROHIBITED_SUBSTRINGS = (
    "serial",
    "asset_tag",
    "identifying_number",
    "mac_addr",
    "primary_mac",
    "primary_ip",
    "enroll_secret",
    "private_key",
    "password",
)

# Device-local identity/host labels kept strictly out of hardware_catalog product identifiers.
HOST_LOCAL_NON_PRODUCT_FIELDS = frozenset(
    {
        "uuid",
        "host_uuid",
        "device_uuid",
        "device_id",
        "tenant_id",
        "org_id",
        "team_id",
        "hostname",
        "computer_name",
        "local_hostname",
        "display_name",
    }
)

SENTINEL_HARDWARE_VALUES = frozenset(
    {
        "",
        "none",
        "n/a",
        "na",
        "unknown",
        "not specified",
        "to be filled by o.e.m.",
        "default string",
        "system product name",
        "system manufacturer",
        "system version",
        "base board product name",
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
    }
)

REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
SENSITIVE_SCRUB_WORDS = (
    re.compile(r"(?i)(Bearer\s+)(?!\[REDACTED\])[A-Za-z0-9._\-+/=]+"),
    re.compile(
        r"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization|enroll[_-]?secret)"
        r"(\s*[:=]\s*)(?:Bearer\s+)?([^\s,;\"'}]+)"
    ),
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_SEMVER_RE = re.compile(r"^(?:fleet-v)?(?P<maj>\d+)\.(?P<min>\d+)\.(?P<pat>\d+)$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_PCI_HEX4_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{4})$")


@dataclass(frozen=True)
class SurfaceCapability:
    capability_id: str
    source: str
    surface: str
    spec_path: str
    editions: tuple[str, ...]
    platforms: tuple[str, ...]
    permission: str
    min_version: str
    verified_at_pin: bool
    allowed_fields: tuple[str, ...]
    restricted_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "source": self.source,
            "surface": self.surface,
            "spec_path": self.spec_path,
            "editions": list(self.editions),
            "platforms": list(self.platforms),
            "permission": self.permission,
            "min_version": self.min_version,
            "verified_at_pin": self.verified_at_pin,
            "allowed_fields": list(self.allowed_fields),
            "restricted_fields": list(self.restricted_fields),
        }


CAPABILITY_SURFACE: tuple[SurfaceCapability, ...] = (
    SurfaceCapability(
        capability_id="fleet-host-detail",
        source="fleet-mock-rest",
        surface="/api/v1/fleet/hosts/{id}",
        spec_path="docs/REST API/rest-api.md",
        editions=("free", "premium"),
        platforms=("linux", "macos", "windows"),
        permission="observer",
        min_version="4.62.0",
        verified_at_pin=True,
        allowed_fields=(
            "uuid",
            "team_id",
            "platform",
            "os_version",
            "osquery_version",
            "hardware_vendor",
            "hardware_model",
            "hardware_version",
            "hardware_sku",
            "cpu_brand",
            "cpu_type",
            "cpu_subtype",
            "cpu_physical_cores",
            "cpu_logical_cores",
            "memory",
            "detail_updated_at",
        ),
        restricted_fields=(
            "hardware_serial",
            "board_serial",
            "primary_mac",
            "primary_ip",
            "asset_tag",
        ),
    ),
    SurfaceCapability(
        capability_id="fleet-hosts-list",
        source="fleet-mock-rest",
        surface="/api/v1/fleet/hosts",
        spec_path="docs/REST API/rest-api.md",
        editions=("free", "premium"),
        platforms=("linux", "macos", "windows"),
        permission="observer",
        min_version="4.62.0",
        verified_at_pin=True,
        allowed_fields=(
            "uuid",
            "team_id",
            "platform",
            "os_version",
            "osquery_version",
            "hardware_vendor",
            "hardware_model",
            "hardware_version",
            "cpu_brand",
            "cpu_type",
            "cpu_physical_cores",
            "cpu_logical_cores",
            "memory",
            "detail_updated_at",
        ),
        restricted_fields=(
            "hardware_serial",
            "board_serial",
            "primary_mac",
            "primary_ip",
            "asset_tag",
        ),
    ),
    SurfaceCapability(
        capability_id="fleet-teams-scope",
        source="fleet-mock-rest",
        surface="/api/v1/fleet/teams",
        spec_path="docs/REST API/rest-api.md",
        editions=("premium",),
        platforms=("linux", "macos", "windows"),
        permission="observer",
        min_version="4.62.0",
        verified_at_pin=True,
        allowed_fields=("id", "name"),
        restricted_fields=(),
    ),
    SurfaceCapability(
        capability_id="osquery-system-info",
        source="osquery-recorded",
        surface="system_info",
        spec_path="specs/system_info.table",
        editions=("n/a",),
        platforms=("linux", "macos", "windows"),
        permission="unprivileged",
        min_version="5.14.1",
        verified_at_pin=True,
        allowed_fields=(
            "uuid",
            "hostname",
            "computer_name",
            "local_hostname",
            "cpu_type",
            "cpu_subtype",
            "cpu_brand",
            "cpu_physical_cores",
            "cpu_logical_cores",
            "cpu_sockets",
            "cpu_microcode",
            "physical_memory",
            "hardware_vendor",
            "hardware_model",
            "hardware_version",
            "hardware_sku",
            "board_vendor",
            "board_model",
            "board_version",
        ),
        restricted_fields=("hardware_serial", "board_serial"),
    ),
    SurfaceCapability(
        capability_id="osquery-cpu-info",
        source="osquery-recorded",
        surface="cpu_info",
        spec_path="specs/cpu_info.table",
        editions=("n/a",),
        platforms=("linux", "macos", "windows"),
        permission="unprivileged",
        min_version="5.14.1",
        verified_at_pin=True,
        allowed_fields=(
            "device_id",
            "model",
            "manufacturer",
            "processor_type",
            "number_of_cores",
            "logical_processors",
            "address_width",
            "max_clock_speed",
            "socket_designation",
        ),
        restricted_fields=("cpu_serial", "processor_serial_number"),
    ),
    SurfaceCapability(
        capability_id="osquery-pci-devices",
        source="osquery-recorded",
        surface="pci_devices",
        spec_path="specs/posix/pci_devices.table",
        editions=("n/a",),
        platforms=("linux", "macos"),
        permission="unprivileged",
        min_version="5.14.1",
        verified_at_pin=True,
        allowed_fields=(
            "pci_slot",
            "pci_class",
            "pci_class_id",
            "pci_subclass",
            "pci_subclass_id",
            "driver",
            "vendor",
            "vendor_id",
            "model",
            "model_id",
            "subsystem_vendor",
            "subsystem_vendor_id",
            "subsystem_model",
            "subsystem_model_id",
        ),
        restricted_fields=(),
    ),
    SurfaceCapability(
        capability_id="osquery-npu-accelerators",
        source="osquery-recorded",
        surface="npu_accelerators",
        spec_path="specs/npu_accelerators.table",
        editions=("n/a",),
        platforms=("linux", "macos", "windows"),
        permission="unprivileged",
        min_version="5.16.0",
        verified_at_pin=False,
        allowed_fields=("vendor", "model", "vendor_id", "model_id", "driver"),
        restricted_fields=("serial_number",),
    ),
)

CAPABILITY_BY_ID = {cap.capability_id: cap for cap in CAPABILITY_SURFACE}
OSQUERY_TABLES = {
    cap.surface: cap for cap in CAPABILITY_SURFACE if cap.source == "osquery-recorded"
}


@dataclass(frozen=True)
class HardwareFieldSpec:
    fact_key: str
    value_type: str  # "str" | "int" | "pci_hex4"
    unit: str | None
    product_identifier: bool
    required_for_complete: bool = False


HARDWARE_FIELD_SPECS: dict[str, HardwareFieldSpec] = {
    "hardware.vendor": HardwareFieldSpec("hardware.vendor", "str", None, True, True),
    "hardware.model": HardwareFieldSpec("hardware.model", "str", None, True, True),
    "hardware.version": HardwareFieldSpec("hardware.version", "str", None, True, False),
    "hardware.sku": HardwareFieldSpec("hardware.sku", "str", None, True, False),
    "board.vendor": HardwareFieldSpec("board.vendor", "str", None, True, False),
    "board.model": HardwareFieldSpec("board.model", "str", None, True, False),
    "board.version": HardwareFieldSpec("board.version", "str", None, True, False),
    "cpu.manufacturer": HardwareFieldSpec("cpu.manufacturer", "str", None, True, False),
    "cpu.brand": HardwareFieldSpec("cpu.brand", "str", None, True, False),
    "cpu.model": HardwareFieldSpec("cpu.model", "str", None, True, True),
    "cpu.architecture": HardwareFieldSpec("cpu.architecture", "str", None, True, False),
    "cpu.subtype": HardwareFieldSpec("cpu.subtype", "str", None, True, False),
    "cpu.microcode": HardwareFieldSpec("cpu.microcode", "str", None, False, False),
    "cpu.physical_cores": HardwareFieldSpec("cpu.physical_cores", "int", "cores", True, False),
    "cpu.logical_cores": HardwareFieldSpec("cpu.logical_cores", "int", "cores", True, False),
    "cpu.sockets": HardwareFieldSpec("cpu.sockets", "int", "sockets", True, False),
    "cpu.address_width_bits": HardwareFieldSpec("cpu.address_width_bits", "int", "bits", True, False),
    "cpu.max_clock_speed_mhz": HardwareFieldSpec("cpu.max_clock_speed_mhz", "int", "MHz", True, False),
    "memory.bytes": HardwareFieldSpec("memory.bytes", "int", "bytes", True, False),
    "pci.vendor_id": HardwareFieldSpec("pci.vendor_id", "pci_hex4", None, True, False),
    "pci.model_id": HardwareFieldSpec("pci.model_id", "pci_hex4", None, True, False),
    "pci.subsystem_vendor_id": HardwareFieldSpec("pci.subsystem_vendor_id", "pci_hex4", None, True, False),
    "pci.subsystem_model_id": HardwareFieldSpec("pci.subsystem_model_id", "pci_hex4", None, True, False),
    "pci.vendor": HardwareFieldSpec("pci.vendor", "str", None, True, False),
    "pci.model": HardwareFieldSpec("pci.model", "str", None, True, False),
    "pci.class": HardwareFieldSpec("pci.class", "str", None, True, False),
    "pci.class_id": HardwareFieldSpec("pci.class_id", "pci_hex4", None, True, False),
    "pci.subclass": HardwareFieldSpec("pci.subclass", "str", None, True, False),
    "pci.subclass_id": HardwareFieldSpec("pci.subclass_id", "pci_hex4", None, True, False),
    "pci.driver": HardwareFieldSpec("pci.driver", "str", None, False, False),
    "pci.slot": HardwareFieldSpec("pci.slot", "str", None, False, False),
    "npu.vendor": HardwareFieldSpec("npu.vendor", "str", None, True, False),
    "npu.model": HardwareFieldSpec("npu.model", "str", None, True, False),
    "npu.vendor_id": HardwareFieldSpec("npu.vendor_id", "pci_hex4", None, True, False),
    "npu.model_id": HardwareFieldSpec("npu.model_id", "pci_hex4", None, True, False),
}

FLEET_FIELD_MAP: dict[str, str] = {
    "hardware_vendor": "hardware.vendor",
    "hardware_model": "hardware.model",
    "hardware_version": "hardware.version",
    "hardware_sku": "hardware.sku",
    "cpu_brand": "cpu.brand",
    "cpu_type": "cpu.architecture",
    "cpu_subtype": "cpu.subtype",
    "cpu_physical_cores": "cpu.physical_cores",
    "cpu_logical_cores": "cpu.logical_cores",
    "memory": "memory.bytes",
}

OSQUERY_FIELD_MAPS: dict[str, dict[str, str]] = {
    "system_info": {
        "hardware_vendor": "hardware.vendor",
        "hardware_model": "hardware.model",
        "hardware_version": "hardware.version",
        "hardware_sku": "hardware.sku",
        "board_vendor": "board.vendor",
        "board_model": "board.model",
        "board_version": "board.version",
        "cpu_brand": "cpu.brand",
        "cpu_type": "cpu.architecture",
        "cpu_subtype": "cpu.subtype",
        "cpu_microcode": "cpu.microcode",
        "cpu_physical_cores": "cpu.physical_cores",
        "cpu_logical_cores": "cpu.logical_cores",
        "cpu_sockets": "cpu.sockets",
        "physical_memory": "memory.bytes",
    },
    "cpu_info": {
        "manufacturer": "cpu.manufacturer",
        "model": "cpu.model",
        "processor_type": "cpu.architecture",
        "number_of_cores": "cpu.physical_cores",
        "logical_processors": "cpu.logical_cores",
        "address_width": "cpu.address_width_bits",
        "max_clock_speed": "cpu.max_clock_speed_mhz",
    },
    "pci_devices": {
        "vendor_id": "pci.vendor_id",
        "model_id": "pci.model_id",
        "subsystem_vendor_id": "pci.subsystem_vendor_id",
        "subsystem_model_id": "pci.subsystem_model_id",
        "vendor": "pci.vendor",
        "model": "pci.model",
        "pci_class": "pci.class",
        "pci_class_id": "pci.class_id",
        "pci_subclass": "pci.subclass",
        "pci_subclass_id": "pci.subclass_id",
        "driver": "pci.driver",
        "pci_slot": "pci.slot",
    },
    "npu_accelerators": {
        "vendor": "npu.vendor",
        "model": "npu.model",
        "vendor_id": "npu.vendor_id",
        "model_id": "npu.model_id",
    },
}


def capabilities() -> dict[str, Any]:
    """Return the pinned hardware inventory capability contract."""
    return {
        "schema_version": SCHEMA_VERSION,
        "phase": 2,
        "requires_phase1_gate": True,
        "read_only": True,
        "max_rows": MAX_ROWS,
        "max_limit": MAX_LIMIT,
        "pins": {"fleet": FLEET_PIN, "osquery": OSQUERY_PIN},
        "surfaces": [cap.to_dict() for cap in CAPABILITY_SURFACE],
    }


def render_capability_table() -> str:
    """Render the Markdown capability matrix embedded in hardware-inventory.md."""
    lines = [
        "| id | source | surface | OSes | editions | permission | min version | verified at pin |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for cap in CAPABILITY_SURFACE:
        verified = "yes" if cap.verified_at_pin else "no (version-gated)"
        lines.append(
            f"| `{cap.capability_id}` | {cap.source} | `{cap.surface}` | "
            f"{', '.join(cap.platforms)} | {', '.join(cap.editions)} | "
            f"{cap.permission} | `{cap.min_version}` | {verified} |"
        )
    return "\n".join(lines)


def parse_semver(value: str | None) -> tuple[int, int, int] | None:
    if not isinstance(value, str):
        return None
    match = _SEMVER_RE.fullmatch(value.strip())
    if not match:
        return None
    return (int(match.group("maj")), int(match.group("min")), int(match.group("pat")))


def version_at_least(actual: str | None, minimum: str) -> bool | None:
    parsed_actual = parse_semver(actual)
    parsed_min = parse_semver(minimum)
    if parsed_actual is None or parsed_min is None:
        return None
    return parsed_actual >= parsed_min


def is_valid_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    lowered = value.strip().lower()
    if lowered in SENTINEL_HARDWARE_VALUES:
        return False
    return bool(_UUID_RE.fullmatch(lowered))


def is_prohibited_field(name: str) -> bool:
    lowered = str(name).strip().lower()
    if lowered in PROHIBITED_RAW_ASSET_FIELDS:
        return True
    return any(sub in lowered for sub in PROHIBITED_SUBSTRINGS)


def scrub_text(text: str) -> str:
    cleaned = str(text)
    for rx in SENSITIVE_SCRUB_WORDS:
        if rx.pattern.startswith("(?i)(Bearer"):
            cleaned = rx.sub(r"\1[REDACTED]", cleaned)
        else:
            cleaned = rx.sub(r"\1\2[REDACTED]", cleaned)
    return cleaned


def validate_operator_origin(base_url: Any, *, dns_resolved: bool, tls_verify: bool) -> str | None:
    """Validate operator-supplied HTTPS DNS origin; return rejection disposition or None."""
    if not isinstance(base_url, str) or not base_url.strip():
        return REJECTED_INSECURE_TRANSPORT
    parsed = urlparse(base_url.strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return REJECTED_INSECURE_TRANSPORT
    host = parsed.hostname.rstrip(".")
    try:
        ipaddress.ip_address(host)
        return REJECTED_INSECURE_TRANSPORT
    except ValueError:
        pass
    labels = host.split(".")
    if any(not _DNS_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return REJECTED_INSECURE_TRANSPORT
    if not tls_verify or not dns_resolved:
        return REJECTED_TLS_ERROR
    return None


_WRITE_SEGMENTS = frozenset(
    {
        "run",
        "scripts",
        "queries",
        "lock",
        "unlock",
        "wipe",
        "enroll",
        "install",
        "uninstall",
        "mdm",
        "enroll_secret",
        "spec",
    }
)
_ALLOWED_FLEET_HOST_DETAIL_RE = re.compile(r"^/api/v1/fleet/hosts/\d+$")


def evaluate_fleet_request(method: Any, path: Any) -> tuple[bool, str, str]:
    """Fail-closed pre-wire evaluation for Fleet REST requests."""
    if not isinstance(method, str) or not isinstance(path, str):
        return False, PROHIBITED_WRITE, "Fleet request requires string method and path"
    norm_method = method.strip().upper()
    norm_path = path.strip().split("?", 1)[0]
    if norm_method != READ_ONLY_METHOD:
        return False, PROHIBITED_WRITE, f"Method {norm_method!r} is prohibited; read-only GET required"
    if not norm_path.startswith(FLEET_API_PREFIX):
        return False, PROHIBITED_WRITE, f"Path {norm_path!r} is outside {FLEET_API_PREFIX}"
    segments = [seg for seg in norm_path[len(FLEET_API_PREFIX):].split("/") if seg]
    if any(seg in _WRITE_SEGMENTS for seg in segments):
        return False, PROHIBITED_WRITE, f"Path {norm_path!r} targets a prohibited write/secret surface"
    if norm_path in ("/api/v1/fleet/hosts", "/api/v1/fleet/teams") or _ALLOWED_FLEET_HOST_DETAIL_RE.fullmatch(norm_path):
        return True, ACCEPTED, "Approved read-only Fleet hardware inventory endpoint"
    return False, REJECTED_ENDPOINT, f"Endpoint {norm_path!r} is not on the approved hardware inventory surface"


_DISALLOWED_SQL_RE = re.compile(
    r"\b(?:UNION|INTERSECT|EXCEPT|JOIN|WHERE|GROUP|ORDER|HAVING|INTO|OUTFILE|"
    r"PRAGMA|ATTACH|DETACH|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|VACUUM|"
    r"LOAD_EXTENSION)\b",
    re.IGNORECASE,
)
_SELECT_RE = re.compile(
    r"^\s*SELECT\s+(?P<cols>.+?)\s+FROM\s+(?P<table>[a-zA-Z_][a-zA-Z0-9_]*)"
    r"(?:\s+LIMIT\s+(?P<limit>\d+))?\s*;?\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class EvaluatedQuery:
    allowed: bool
    disposition: str
    table: str | None
    columns: tuple[str, ...]
    detail: str


def evaluate_osquery_sql(
    query: Any,
    *,
    runtime_os: str | None,
    osquery_version: str | None,
) -> EvaluatedQuery:
    """Conservative lexical gate for recorded osquery SQL statements."""
    if not isinstance(query, str) or not query.strip():
        return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, None, (), "Query must be a non-empty SQL string")
    if "--" in query or "/*" in query or "*/" in query:
        return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, None, (), "SQL comments are prohibited")
    stripped = query.strip()
    if ";" in stripped[:-1]:
        return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, None, (), "Multiple SQL statements are prohibited")
    if _DISALLOWED_SQL_RE.search(stripped):
        return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, None, (), "Disallowed SQL clause or keyword")
    match = _SELECT_RE.fullmatch(stripped)
    if not match:
        return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, None, (), "Only single-table SELECT [LIMIT n] is permitted")

    table = match.group("table").lower()
    raw_cols = match.group("cols").strip()
    limit_str = match.group("limit")
    if limit_str is not None:
        limit_val = int(limit_str)
        if limit_val < 1 or limit_val > MAX_LIMIT:
            return EvaluatedQuery(
                False,
                REJECTED_QUERY_SHAPE,
                table,
                (),
                f"LIMIT {limit_val} outside allowed 1..{MAX_LIMIT}",
            )

    if "*" in raw_cols or "(" in raw_cols or ")" in raw_cols:
        return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, table, (), "Wildcards and SQL functions are prohibited")

    cols: list[str] = []
    for part in raw_cols.split(","):
        tok = part.strip()
        if not tok or " " in tok:
            return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, table, (), "Invalid column projection")
        if "." in tok:
            prefix, col_name = tok.split(".", 1)
            if prefix.lower() != table:
                return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, table, (), "Cross-table column reference")
            tok = col_name
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", tok):
            return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, table, (), f"Malformed column identifier {tok!r}")
        cols.append(tok.lower())

    cap = OSQUERY_TABLES.get(table)
    if cap is None:
        return EvaluatedQuery(False, REJECTED_QUERY_SHAPE, table, tuple(cols), f"Table {table!r} is not allowlisted")

    for col in cols:
        if col in cap.restricted_fields or is_prohibited_field(col):
            return EvaluatedQuery(
                False,
                REJECTED_RESTRICTED_COLUMN,
                table,
                tuple(cols),
                f"Restricted serial/asset column {col!r} is prohibited",
            )
        if col not in cap.allowed_fields:
            return EvaluatedQuery(
                False,
                REJECTED_QUERY_SHAPE,
                table,
                tuple(cols),
                f"Column {col!r} is not allowlisted for table {table!r}",
            )

    # Version gate
    if not cap.verified_at_pin:
        return EvaluatedQuery(
            False,
            VERSION_GATED,
            table,
            tuple(cols),
            f"Table {table!r} requires osquery>={cap.min_version} and is unverified at pin {OSQUERY_PIN}",
        )
    ok_ver = version_at_least(osquery_version, cap.min_version)
    if ok_ver is not True:
        return EvaluatedQuery(
            False,
            VERSION_GATED,
            table,
            tuple(cols),
            f"Runtime osquery version {osquery_version!r} below {cap.min_version}",
        )

    # OS gate
    if runtime_os is None:
        return EvaluatedQuery(False, NOT_YET_VERIFIED, table, tuple(cols), "Target host OS is unknown")
    os_norm = runtime_os.strip().lower()
    if os_norm in UNSUPPORTED_MOBILE_OSES:
        return EvaluatedQuery(False, UNSUPPORTED_FOR_OS, table, tuple(cols), f"osquery unsupported on {os_norm}")
    if os_norm not in KNOWN_OSES:
        return EvaluatedQuery(False, NOT_YET_VERIFIED, table, tuple(cols), f"OS {os_norm!r} is not yet verified")
    if os_norm not in cap.platforms:
        return EvaluatedQuery(
            False,
            UNSUPPORTED_FOR_OS,
            table,
            tuple(cols),
            f"Table {table!r} is unsupported on {os_norm}",
        )

    return EvaluatedQuery(True, ACCEPTED, table, tuple(cols), "Query approved for recorded replay")


def normalize_typed_fact_value(spec: HardwareFieldSpec, raw_val: Any) -> tuple[Any, str, str]:
    """Normalize a raw source value into (typed_value, verification_state, field_status).

    Never fabricates missing/sentinel values and never coerces invalid non-numeric
    strings into integers.
    """
    if raw_val is None:
        return None, "unknown", "null"

    if spec.value_type == "int":
        if isinstance(raw_val, bool):
            return None, "unverified", "incompatible"
        if isinstance(raw_val, int):
            if raw_val < 0:
                return None, "unverified", "incompatible"
            return raw_val, "unverified", "present"
        if isinstance(raw_val, str):
            trimmed = raw_val.strip()
            if trimmed.lower() in SENTINEL_HARDWARE_VALUES:
                return None, "unknown", "sentinel" if trimmed else "missing"
            if re.fullmatch(r"\d+", trimmed):
                return int(trimmed), "unverified", "present"
            return None, "unverified", "incompatible"
        return None, "unverified", "incompatible"

    if spec.value_type == "pci_hex4":
        if not isinstance(raw_val, str):
            return None, "unverified", "incompatible"
        trimmed = raw_val.strip()
        if trimmed.lower() in SENTINEL_HARDWARE_VALUES:
            return None, "unknown", "sentinel" if trimmed else "missing"
        match = _PCI_HEX4_RE.fullmatch(trimmed)
        if not match:
            return None, "unverified", "incompatible"
        return f"0x{match.group(1).lower()}", "unverified", "present"

    # String identifier/label
    if not isinstance(raw_val, str):
        return None, "unverified", "incompatible"
    trimmed = raw_val.strip()
    if not trimmed:
        return None, "unknown", "missing"
    if trimmed.lower() in SENTINEL_HARDWARE_VALUES:
        return None, "unknown", "sentinel"
    return trimmed, "unverified", "present"
