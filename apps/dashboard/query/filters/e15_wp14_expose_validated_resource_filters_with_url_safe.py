"""Validated resource filters with URL-safe nonprivate state (E15-14, UAD-E15-WP14-T01, #1147).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/query/filters/`` so full-repo pytest runs never collide.

Provides resource-scoped, allowlisted query filter validation, canonical URL
roundtripping, non-private filter chips, and reset/navigation state
preservation across both dashboard planes:

- **private user/device plane** (``user_data``): ``inventory_devices``,
  ``inventory_observations``, and ``inventory_installations`` require an
  active session tenant, active membership, and ``tenant:read`` scope before
  filters, chips, or records render;
- **shared catalog plane** (``hardware_catalog``, ``software_catalog``):
  ``catalog_hardware`` and ``catalog_software`` reject tenant context and
  never accept unit-specific identifiers or attributes;
- **URL & chip privacy**: private keys (``tenant_id``, ``device_id``,
  ``serial``, ``udid``, ``email``, ``token``, ``cursor``, etc.) and private
  values (UUIDs, emails, MACs, long hex strings, opaque ``dev_``/``tnt_``/
  ``unit_`` handles, ``key:val`` private tokens) fail closed and never enter
  URLs or filter chips;
- **reset & navigation**: pagination cursors stay in shell memory and reset
  whenever filters change, while selected filter meaning (name, operator,
  canonical value, human-readable label, and chip semantics) is preserved
  across URL roundtrips, pagination/sort resets, and compatible navigation;
- **passive-only & WCAG 2.2 AA**: read-only capabilities with no collector or
  compute execution, non-color-only chip labels, 44 px targets, keyboard
  support, and polite/assertive live-region announcements.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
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
    ContractValidationError,
    ERROR_CATALOG,
    Plane,
    validate_tenant_id,
)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

CONTRACT_VERSION = "1.0.0"
PAGE_TITLE = "Resource query filters"
PAGE_HEADING_ID = "resource-filters-heading"
FILTER_BAR_ID = "resource-filter-bar"
MAIN_LANDMARK = "main-content"
REQUIRED_PRIVATE_SCOPE = "tenant:read"
REQUIRED_CATALOG_SCOPE = "catalog:read"
SLOW_THRESHOLD_MS = 1500

MAX_QUERY_STRING_LENGTH = 1024
MAX_FILTER_VALUE_LENGTH = 128
MAX_FILTERS = 8
MAX_HISTORY_ENTRIES = 50

MIN_INSTANT = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_INSTANT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
_EXPLICIT_INSTANT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$"
)
_SLUG_VALUE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,63}$")
_OPAQUE_HANDLE_RE = re.compile(r"\b(?:dev|tnt|unit|usr|enr|inst|obs)_[0-9a-f]{8,}\b", re.IGNORECASE)
_PRIVATE_VALUE_PREFIX_RE = re.compile(
    r"(?i)(?:serial|tenant|device|unit|udid|enrollment|email|token|secret|credential|mac|hostname|ip|raw_payload|raw_value)\s*[:=]"
)
_PRIVATE_KEY_TOKENS = (
    "tenant",
    "device",
    "unit",
    "serial",
    "udid",
    "hostname",
    "enrollment",
    "email",
    "token",
    "secret",
    "credential",
    "cursor",
    "rawpayload",
    "rawvalue",
    "rawexcerpt",
    "mac",
    "ipaddr",
    "username",
    "account",
    "password",
    "apikey",
    "authorization",
)

KNOWN_OPERATORS = ("after", "before", "eq", "ne", "gt", "gte", "lt", "lte", "in")
OPERATOR_LABELS = {
    "eq": "is",
    "after": "from",
    "before": "until",
}
MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})
DENIED_HTTP_STATUSES = frozenset({401, 402, 403})
DEFAULT_STATUS_CODE = {
    400: "UAD_REQ_INVALID_FORMAT",
    401: "UAD_AUTH_UNAUTHENTICATED",
    403: "UAD_AUTH_FORBIDDEN",
    404: "UAD_RESOURCE_NOT_FOUND",
    429: "UAD_RATE_LIMITED",
    500: "UAD_INTERNAL",
    503: "UAD_DEPENDENCY_UNAVAILABLE",
}
DENIAL_MESSAGES = {
    "membership_revoked": "Access to this tenant resource was revoked.",
    "membership_expired": "Access to this tenant resource has expired.",
    "membership_missing": "Resource filters are unavailable for this session.",
    "tenant_mismatch": "Resource filters are unavailable for this session.",
    "missing_scope": "You do not have permission to filter this resource.",
    "tenant_context_on_shared_catalog": "Shared catalog routes must not carry tenant context.",
}

VIEW_STATE_KEYS = frozenset({"sort", "order", "q", "page_size"})
ORDER_VALUES = frozenset({"asc", "desc"})
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 25


class ResourceFilterContractError(ValueError):
    """Base error for E15-14 resource filter contract violations."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class ResourceFilterValidationError(ResourceFilterContractError):
    """Raised when URL query parameters or filter predicates fail validation."""


class ResourceFilterSecurityError(ResourceFilterContractError):
    """Raised when a URL, filter chip, or tenant boundary fails closed."""


@dataclass(frozen=True)
class ResourceSpec:
    """Metadata and plane isolation rules for one filterable dashboard resource."""

    resource: str
    route: str
    plane: Plane
    collection: str
    required_scope: str
    title: str
    default_sort: str


RESOURCE_SPECS: dict[str, ResourceSpec] = {
    "inventory_devices": ResourceSpec(
        resource="inventory_devices",
        route="/inventory/devices",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope=REQUIRED_PRIVATE_SCOPE,
        title="Devices",
        default_sort="display_name",
    ),
    "inventory_observations": ResourceSpec(
        resource="inventory_observations",
        route="/inventory/observations",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope=REQUIRED_PRIVATE_SCOPE,
        title="Observations",
        default_sort="observed_at",
    ),
    "inventory_installations": ResourceSpec(
        resource="inventory_installations",
        route="/inventory/software",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope=REQUIRED_PRIVATE_SCOPE,
        title="Installed software",
        default_sort="display_name",
    ),
    "catalog_hardware": ResourceSpec(
        resource="catalog_hardware",
        route="/catalog/hardware",
        plane=Plane.SHARED_CATALOG,
        collection="hardware_catalog",
        required_scope=REQUIRED_CATALOG_SCOPE,
        title="Hardware catalog",
        default_sort="name",
    ),
    "catalog_software": ResourceSpec(
        resource="catalog_software",
        route="/catalog/software",
        plane=Plane.SHARED_CATALOG,
        collection="software_catalog",
        required_scope=REQUIRED_CATALOG_SCOPE,
        title="Software catalog",
        default_sort="name",
    ),
}
ROUTE_TO_RESOURCE: dict[str, str] = {
    spec.route: spec.resource for spec in RESOURCE_SPECS.values()
}


@dataclass(frozen=True)
class FilterFieldSpec:
    """Allowlisted filter definition with human-readable labels."""

    name: str
    field_label: str
    field_type: str  # "enum" | "utc" | "string"
    operators: tuple[str, ...]
    values: tuple[str, ...] = ()
    value_labels: Mapping[str, str] | None = None
    record_key: str | None = None


_PROVENANCE_LABELS = {
    "verified": "Verified",
    "unverified": "Unverified",
    "conflicting": "Conflicting sources",
    "partial": "Partial provenance",
    "unknown": "Unknown provenance",
}
_PLATFORM_LABELS = {
    "any": "Any platform",
    "linux": "Linux",
    "macos": "macOS",
    "windows": "Windows",
    "ios": "iOS",
    "android": "Android",
    "other": "Other",
    "unknown": "Unknown platform",
}
_CONFIDENCE_LABELS = {
    "verified": "Verified",
    "public_spec": "Public spec",
    "evidence_backed": "Evidence-backed",
    "unknown": "Unknown confidence",
}

RESOURCE_GRAMMARS: dict[str, dict[str, FilterFieldSpec]] = {
    "inventory_devices": {
        "platform": FilterFieldSpec(
            name="platform",
            field_label="Platform",
            field_type="enum",
            operators=("eq",),
            values=("linux", "macos", "windows", "ios", "android", "other", "unknown"),
            value_labels=_PLATFORM_LABELS,
        ),
        "vendor": FilterFieldSpec(
            name="vendor",
            field_label="Vendor",
            field_type="string",
            operators=("eq",),
        ),
        "model": FilterFieldSpec(
            name="model",
            field_label="Model",
            field_type="string",
            operators=("eq",),
        ),
        "status": FilterFieldSpec(
            name="status",
            field_label="Device status",
            field_type="enum",
            operators=("eq",),
            values=("online", "offline", "unobserved", "unknown"),
            value_labels={
                "online": "Online",
                "offline": "Offline (stale)",
                "unobserved": "Unobserved",
                "unknown": "Unknown status",
            },
            record_key="observation_status",
        ),
        "management": FilterFieldSpec(
            name="management",
            field_label="Management scope",
            field_type="enum",
            operators=("eq",),
            values=("managed", "unmanaged", "unknown"),
            value_labels={
                "managed": "Managed",
                "unmanaged": "Unmanaged",
                "unknown": "Unknown management",
            },
            record_key="management_status",
        ),
        "provenance": FilterFieldSpec(
            name="provenance",
            field_label="Provenance",
            field_type="enum",
            operators=("eq",),
            values=("verified", "unverified", "conflicting", "partial", "unknown"),
            value_labels=_PROVENANCE_LABELS,
            record_key="provenance_status",
        ),
        "source": FilterFieldSpec(
            name="source",
            field_label="Source",
            field_type="string",
            operators=("eq",),
        ),
        "observed_at": FilterFieldSpec(
            name="observed_at",
            field_label="Observed time",
            field_type="utc",
            operators=("after", "before"),
        ),
        "ingested_at": FilterFieldSpec(
            name="ingested_at",
            field_label="Ingested time",
            field_type="utc",
            operators=("after", "before"),
        ),
    },
    "inventory_observations": {
        "observed_at": FilterFieldSpec(
            name="observed_at",
            field_label="Observed time",
            field_type="utc",
            operators=("after", "before"),
        ),
        "ingested_at": FilterFieldSpec(
            name="ingested_at",
            field_label="Ingested time",
            field_type="utc",
            operators=("after", "before"),
        ),
        "category": FilterFieldSpec(
            name="category",
            field_label="Category",
            field_type="enum",
            operators=("eq",),
            values=("hardware", "software", "capability"),
            value_labels={
                "hardware": "Hardware",
                "software": "Software",
                "capability": "Capability",
            },
        ),
        "status": FilterFieldSpec(
            name="status",
            field_label="Observation status",
            field_type="enum",
            operators=("eq",),
            values=("active", "stale", "deleted"),
            value_labels={
                "active": "Active",
                "stale": "Stale",
                "deleted": "Deleted",
            },
        ),
        "source": FilterFieldSpec(
            name="source",
            field_label="Source",
            field_type="string",
            operators=("eq",),
        ),
        "provenance": FilterFieldSpec(
            name="provenance",
            field_label="Provenance",
            field_type="enum",
            operators=("eq",),
            values=("verified", "unverified", "conflicting", "partial", "unknown"),
            value_labels=_PROVENANCE_LABELS,
            record_key="provenance_status",
        ),
    },
    "inventory_installations": {
        "profile_kind": FilterFieldSpec(
            name="profile_kind",
            field_label="Profile scope",
            field_type="enum",
            operators=("eq",),
            values=("user", "work", "system"),
            value_labels={
                "user": "User profile",
                "work": "Work profile",
                "system": "System profile",
            },
        ),
        "state": FilterFieldSpec(
            name="state",
            field_label="Installation state",
            field_type="enum",
            operators=("eq",),
            values=("observed", "removed", "unknown"),
            value_labels={
                "observed": "Observed",
                "removed": "Removed",
                "unknown": "Unknown state",
            },
        ),
        "platform": FilterFieldSpec(
            name="platform",
            field_label="Platform",
            field_type="enum",
            operators=("eq",),
            values=("linux", "macos", "windows", "ios", "android", "other", "unknown"),
            value_labels=_PLATFORM_LABELS,
        ),
        "source": FilterFieldSpec(
            name="source",
            field_label="Source",
            field_type="string",
            operators=("eq",),
        ),
        "observed_at": FilterFieldSpec(
            name="observed_at",
            field_label="Observed time",
            field_type="utc",
            operators=("after", "before"),
        ),
    },
    "catalog_hardware": {
        "category": FilterFieldSpec(
            name="category",
            field_label="Hardware category",
            field_type="enum",
            operators=("eq",),
            values=("cpu", "gpu", "memory", "storage", "motherboard", "network", "other"),
            value_labels={
                "cpu": "CPU",
                "gpu": "GPU",
                "memory": "Memory",
                "storage": "Storage",
                "motherboard": "Motherboard",
                "network": "Network",
                "other": "Other",
            },
        ),
        "vendor": FilterFieldSpec(
            name="vendor",
            field_label="Manufacturer",
            field_type="string",
            operators=("eq",),
        ),
        "revision_status": FilterFieldSpec(
            name="revision_status",
            field_label="Revision status",
            field_type="enum",
            operators=("eq",),
            values=("evidenced", "unresolved", "unknown"),
            value_labels={
                "evidenced": "Evidenced revision",
                "unresolved": "Unresolved revision",
                "unknown": "Unknown revision",
            },
        ),
        "confidence": FilterFieldSpec(
            name="confidence",
            field_label="Confidence",
            field_type="enum",
            operators=("eq",),
            values=("verified", "public_spec", "evidence_backed", "unknown"),
            value_labels=_CONFIDENCE_LABELS,
        ),
    },
    "catalog_software": {
        "platform": FilterFieldSpec(
            name="platform",
            field_label="Platform",
            field_type="enum",
            operators=("eq",),
            values=("any", "linux", "macos", "windows"),
            value_labels=_PLATFORM_LABELS,
        ),
        "package_type": FilterFieldSpec(
            name="package_type",
            field_label="Package manager",
            field_type="enum",
            operators=("eq",),
            values=("deb", "rpm", "pypi", "npm", "nuget", "generic"),
            value_labels={
                "deb": "APT (.deb)",
                "rpm": "RPM (.rpm)",
                "pypi": "PyPI",
                "npm": "npm",
                "nuget": "NuGet",
                "generic": "Generic package",
            },
        ),
        "license_status": FilterFieldSpec(
            name="license_status",
            field_label="License status",
            field_type="enum",
            operators=("eq",),
            values=("spdx_verified", "unverified", "unknown"),
            value_labels={
                "spdx_verified": "SPDX verified",
                "unverified": "Unverified license",
                "unknown": "Unknown license",
            },
        ),
        "confidence": FilterFieldSpec(
            name="confidence",
            field_label="Confidence",
            field_type="enum",
            operators=("eq",),
            values=("verified", "public_spec", "evidence_backed", "unknown"),
            value_labels=_CONFIDENCE_LABELS,
        ),
    },
}


@dataclass(frozen=True)
class ValidatedFilter:
    """One validated, URL-safe, non-private resource filter."""

    name: str
    operator: str
    value: str
    field_label: str
    operator_label: str
    value_label: str

    @property
    def query_key(self) -> str:
        return self.name if self.operator == "eq" else f"{self.name}_{self.operator}"

    @property
    def chip_id(self) -> str:
        return f"{self.name}:{self.operator}:{self.value}"

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "operator": self.operator,
            "value": self.value,
            "query_key": self.query_key,
            "field_label": self.field_label,
            "operator_label": self.operator_label,
            "value_label": self.value_label,
        }


@dataclass(frozen=True)
class FilterChip:
    """Non-color-only, non-private filter chip projected from a ValidatedFilter."""

    chip_id: str
    name: str
    operator: str
    value: str
    field_label: str
    operator_label: str
    value_label: str
    display_text: str
    remove_aria_label: str
    plane: str
    removable: bool = True
    nonprivate: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "chip_id": self.chip_id,
            "name": self.name,
            "operator": self.operator,
            "value": self.value,
            "field_label": self.field_label,
            "operator_label": self.operator_label,
            "value_label": self.value_label,
            "display_text": self.display_text,
            "remove_aria_label": self.remove_aria_label,
            "plane": self.plane,
            "removable": self.removable,
            "nonprivate": self.nonprivate,
        }


@dataclass(frozen=True)
class ValidatedFilterState:
    """Canonical URL-safe resource filter state and its non-private chips."""

    resource: str
    filters: tuple[ValidatedFilter, ...] = ()

    @property
    def spec(self) -> ResourceSpec:
        return RESOURCE_SPECS[self.resource]

    @property
    def active_count(self) -> int:
        return len(self.filters)

    @property
    def filters_active(self) -> bool:
        return bool(self.filters)

    def to_query_pairs(self) -> list[tuple[str, str]]:
        return sorted((item.query_key, item.value) for item in self.filters)

    def to_query(self) -> str:
        """Deterministic URL query string with zero private identifiers or cursors."""
        pairs = self.to_query_pairs()
        if not pairs:
            return ""
        return urlencode(pairs, quote_via=quote)

    def to_url(self) -> str:
        """Canonical URL path + query string for this resource's filter state."""
        query = self.to_query()
        return f"{self.spec.route}?{query}" if query else self.spec.route

    def chips(self) -> tuple[FilterChip, ...]:
        """Build and verify non-private filter chips."""
        plane_value = self.spec.plane.value
        built: list[FilterChip] = []
        for item in self.filters:
            if item.operator == "eq":
                display_text = f"{item.field_label}: {item.value_label}"
            else:
                display_text = (
                    f"{item.field_label} {item.operator_label} {item.value_label}"
                )
            chip = FilterChip(
                chip_id=item.chip_id,
                name=item.name,
                operator=item.operator,
                value=item.value,
                field_label=item.field_label,
                operator_label=item.operator_label,
                value_label=item.value_label,
                display_text=display_text,
                remove_aria_label=f"Remove filter {display_text}",
                plane=plane_value,
            )
            built.append(chip)
        result = tuple(built)
        assert_chips_nonprivate(result)
        return result

    def without_chip(self, chip_id: str) -> "ValidatedFilterState":
        remaining = tuple(
            item for item in self.filters if item.chip_id != chip_id
        )
        if len(remaining) == len(self.filters):
            raise ResourceFilterValidationError(
                "unknown_chip", "selected filter chip does not exist"
            )
        return ValidatedFilterState(resource=self.resource, filters=remaining)

    def to_public_dict(self) -> dict[str, Any]:
        chips = self.chips()
        return {
            "resource": self.resource,
            "route": self.spec.route,
            "plane": self.spec.plane.value,
            "collection": self.spec.collection,
            "active_count": self.active_count,
            "filters_active": self.filters_active,
            "query": self.to_query(),
            "url": self.to_url(),
            "cursor_in_url": False,
            "filters": [item.to_dict() for item in self.filters],
            "chips": [chip.to_dict() for chip in chips],
        }


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    code: str | None
    message: str
    aria: dict[str, Any]


def get_resource_spec(resource: str) -> ResourceSpec:
    spec = RESOURCE_SPECS.get(resource)
    if spec is None:
        raise ResourceFilterValidationError(
            "unknown_resource", f"unsupported resource {resource!r}"
        )
    return spec


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise ResourceFilterSecurityError(
            "invalid_path", "route path must be absolute without whitespace"
        )
    path_only = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path_only.split("/")):
        raise ResourceFilterSecurityError(
            "invalid_path", "path traversal is not allowed"
        )
    normalized = path_only.rstrip("/") or "/"
    if shell_security.private_value_kind(normalized) is not None or _OPAQUE_HANDLE_RE.search(normalized):
        raise ResourceFilterSecurityError(
            "private_value_in_url", "route path must not carry private identifiers"
        )
    return normalized


def resolve_resource_from_url(url: str) -> tuple[str, str]:
    """Return (resource_name, raw_query_string) for a dashboard resource URL."""
    if not isinstance(url, str):
        raise ResourceFilterValidationError("invalid_url", "URL must be a string")
    if len(url) > MAX_QUERY_STRING_LENGTH + 128:
        raise ResourceFilterValidationError("url_too_long", "URL exceeds maximum length")
    normalized_path = _normalize_path(url)
    resource = ROUTE_TO_RESOURCE.get(normalized_path)
    if resource is None:
        raise ResourceFilterValidationError(
            "unknown_resource", "URL does not match a filterable resource route"
        )
    raw_query = url.split("?", 1)[1] if "?" in url else ""
    return resource, raw_query


def _assert_safe_key(key: object) -> str:
    if not isinstance(key, str) or not key or not key.strip():
        raise ResourceFilterValidationError(
            "invalid_filter", "filter key must be a non-empty string"
        )
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in key):
        raise ResourceFilterSecurityError(
            "control_character", "filter key contains a control character"
        )
    normalized = shell_security.normalize_key(key)
    if normalized in shell_security.FORBIDDEN_PRIVATE_KEYS or any(
        token in normalized for token in _PRIVATE_KEY_TOKENS
    ):
        raise ResourceFilterSecurityError(
            "private_key_forbidden", "private identifier keys are forbidden in URL filters"
        )
    return key


def _assert_safe_value(key: str, value: object) -> str:
    if not isinstance(value, str):
        raise ResourceFilterValidationError(
            "invalid_value", f"filter {key!r} value must be a string"
        )
    if not value or not value.strip():
        raise ResourceFilterValidationError(
            "empty_filter_value", f"filter {key!r} must not have an empty value"
        )
    if len(value) > MAX_FILTER_VALUE_LENGTH:
        raise ResourceFilterValidationError(
            "filter_value_too_long",
            f"filter {key!r} exceeds {MAX_FILTER_VALUE_LENGTH} characters",
        )
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ResourceFilterSecurityError(
            "control_character", f"filter {key!r} contains a control character"
        )
    if shell_security.private_value_kind(value) is not None:
        raise ResourceFilterSecurityError(
            "private_value_in_url", f"filter {key!r} contains a private identifier"
        )
    if _OPAQUE_HANDLE_RE.search(value):
        raise ResourceFilterSecurityError(
            "private_value_in_url", f"filter {key!r} contains an opaque unit handle"
        )
    if _PRIVATE_VALUE_PREFIX_RE.search(value):
        raise ResourceFilterSecurityError(
            "private_value_in_url", f"filter {key!r} names a private identifier"
        )
    return value


def _assert_nonprivate_text(text: str, where: str) -> None:
    if shell_security.private_value_kind(text) is not None:
        raise ResourceFilterSecurityError(
            "private_value_in_chip", f"{where} contains a private identifier"
        )
    if _OPAQUE_HANDLE_RE.search(text):
        raise ResourceFilterSecurityError(
            "private_value_in_chip", f"{where} contains an opaque handle"
        )
    if _PRIVATE_VALUE_PREFIX_RE.search(text):
        raise ResourceFilterSecurityError(
            "private_value_in_chip", f"{where} names a private identifier"
        )


def assert_chips_nonprivate(chips: Sequence[FilterChip | Mapping[str, Any]]) -> None:
    """Defense-in-depth invariant: chips never leak tenant, device, or raw IDs."""
    for idx, chip in enumerate(chips):
        data = chip.to_dict() if isinstance(chip, FilterChip) else dict(chip)
        try:
            shell_security.assert_no_private_keys(data, f"chips[{idx}]")
        except shell_security.ShellSecurityError as exc:
            raise ResourceFilterSecurityError(exc.code, exc.message) from exc
        for field_name, val in data.items():
            if isinstance(val, str):
                _assert_nonprivate_text(val, f"chips[{idx}].{field_name}")


def normalize_utc_timestamp(value: str) -> str:
    """Validate an explicit-offset ISO-8601 timestamp and normalize to UTC 'Z'."""
    if not isinstance(value, str) or not _EXPLICIT_INSTANT_RE.fullmatch(value):
        raise ResourceFilterValidationError(
            "malformed_range",
            "UTC filter requires an explicit-offset ISO-8601 timestamp",
        )
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized).astimezone(timezone.utc)
    except ValueError as exc:
        raise ResourceFilterValidationError(
            "malformed_range", "timestamp is not a valid calendar instant"
        ) from exc
    if dt < MIN_INSTANT or dt > MAX_INSTANT:
        raise ResourceFilterValidationError(
            "malformed_range", "timestamp is outside supported bounds"
        )
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0").rstrip(".") + "Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_instant(value: str) -> datetime:
    normalized = normalize_utc_timestamp(value)
    return datetime.fromisoformat(normalized.replace("Z", "+00:00"))


def _split_filter_key(key: str) -> tuple[str, str]:
    for operator in sorted(KNOWN_OPERATORS, key=len, reverse=True):
        suffix = "_" + operator
        if key.endswith(suffix) and len(key) > len(suffix):
            return key[: -len(suffix)], operator
    return key, "eq"


def _parse_raw_input(source: str | Mapping[str, Any] | None) -> dict[str, str]:
    if source is None or source == "":
        return {}
    if isinstance(source, Mapping):
        raw_params: dict[str, str] = {}
        for key, value in source.items():
            safe_key = _assert_safe_key(key)
            if safe_key in raw_params:
                raise ResourceFilterValidationError(
                    "duplicate_filter", f"duplicate filter {safe_key!r}"
                )
            raw_params[safe_key] = _assert_safe_value(safe_key, value)
        return raw_params
    if not isinstance(source, str):
        raise ResourceFilterValidationError(
            "invalid_query_state", "query must be a string or mapping"
        )
    if len(source) > MAX_QUERY_STRING_LENGTH:
        raise ResourceFilterValidationError(
            "query_too_long", f"query exceeds {MAX_QUERY_STRING_LENGTH} characters"
        )
    text = source[1:] if source.startswith("?") else source
    if not text:
        return {}
    raw_params = {}
    for key, value in parse_qsl(text, keep_blank_values=True, strict_parsing=False):
        safe_key = _assert_safe_key(key)
        if safe_key in raw_params:
            raise ResourceFilterValidationError(
                "duplicate_filter", f"duplicate query parameter {safe_key!r}"
            )
        raw_params[safe_key] = _assert_safe_value(safe_key, value)
    return raw_params


def parse_resource_filters(
    resource: str,
    query_or_params: str | Mapping[str, Any] | None = None,
) -> ValidatedFilterState:
    """Validate URL query string or mapping against the resource's allowlisted grammar."""
    get_resource_spec(resource)
    grammar = RESOURCE_GRAMMARS[resource]
    raw_params = _parse_raw_input(query_or_params)

    if len(raw_params) > MAX_FILTERS:
        raise ResourceFilterValidationError(
            "too_many_filters", f"at most {MAX_FILTERS} active filters are allowed"
        )

    parsed: list[ValidatedFilter] = []
    for raw_key, raw_value in raw_params.items():
        name, operator = _split_filter_key(raw_key)
        spec = grammar.get(name)
        if spec is None:
            raise ResourceFilterValidationError(
                "unknown_filter",
                f"filter {name!r} is not supported on {resource!r}",
            )
        if operator not in spec.operators:
            raise ResourceFilterValidationError(
                "unsupported_operator",
                f"operator {operator!r} is not supported for filter {name!r}",
            )

        if spec.field_type == "utc":
            canonical_value = normalize_utc_timestamp(raw_value)
            value_label = canonical_value
        elif spec.field_type == "enum":
            candidate = raw_value.strip().lower()
            if candidate not in spec.values:
                raise ResourceFilterValidationError(
                    "invalid_value",
                    f"filter {name!r} value is not allowlisted for {resource!r}",
                )
            canonical_value = candidate
            value_label = (
                spec.value_labels[canonical_value]
                if spec.value_labels and canonical_value in spec.value_labels
                else canonical_value
            )
        else:
            candidate = raw_value.strip().lower()
            if not _SLUG_VALUE_RE.fullmatch(candidate):
                raise ResourceFilterValidationError(
                    "invalid_value",
                    f"filter {name!r} value contains unsupported characters",
                )
            canonical_value = candidate
            value_label = canonical_value

        parsed.append(
            ValidatedFilter(
                name=name,
                operator=operator,
                value=canonical_value,
                field_label=spec.field_label,
                operator_label=OPERATOR_LABELS[operator],
                value_label=value_label,
            )
        )

    by_name: dict[str, dict[str, str]] = {}
    for item in parsed:
        by_name.setdefault(item.name, {})[item.operator] = item.value
    for name, bounds in by_name.items():
        if "after" in bounds and "before" in bounds:
            if _parse_instant(bounds["after"]) > _parse_instant(bounds["before"]):
                raise ResourceFilterValidationError(
                    "malformed_range",
                    f"filter {name!r}: after timestamp is later than before",
                )

    parsed.sort(key=lambda item: (item.name, item.operator))
    state = ValidatedFilterState(resource=resource, filters=tuple(parsed))
    state.chips()  # Enforce non-private chip invariant eagerly.
    return state


def parse_resource_url(url: str) -> ValidatedFilterState:
    """Parse a full resource route + query URL into ValidatedFilterState."""
    resource, raw_query = resolve_resource_from_url(url)
    return parse_resource_filters(resource, raw_query)


def parse_view_state(params: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate non-filter URL view state (sort/order/q/page_size), never cursor."""
    if not params:
        return {"sort": None, "order": "asc", "q": None, "page_size": DEFAULT_PAGE_SIZE}
    unknown = set(params) - VIEW_STATE_KEYS
    if unknown:
        for key in sorted(unknown):
            _assert_safe_key(key)
        raise ResourceFilterValidationError(
            "unknown_view_key", f"unsupported view state keys: {sorted(unknown)}"
        )
    sort = params.get("sort")
    if sort is not None:
        _assert_safe_value("sort", str(sort))
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", str(sort)):
            raise ResourceFilterValidationError("invalid_sort", "sort key is invalid")
    order = params.get("order", "asc")
    if order not in ORDER_VALUES:
        raise ResourceFilterValidationError("invalid_order", "order must be asc or desc")
    q = params.get("q")
    if q is not None:
        q = _assert_safe_value("q", str(q)).strip()
    page_size = params.get("page_size", DEFAULT_PAGE_SIZE)
    if isinstance(page_size, bool) or not isinstance(page_size, int):
        raise ResourceFilterValidationError(
            "invalid_page_size", "page_size must be an integer"
        )
    if not MIN_PAGE_SIZE <= page_size <= MAX_PAGE_SIZE:
        raise ResourceFilterValidationError(
            "invalid_page_size", "page_size is out of bounds"
        )
    return {"sort": sort, "order": order, "q": q, "page_size": page_size}


def _aria(status: str, message: str) -> dict[str, Any]:
    _assert_nonprivate_text(message, "announcement")
    base = shell_a11y.announce(status)
    return {
        "role": base["role"],
        "aria_live": base["aria_live"],
        "aria_atomic": True,
        "message": message,
        "focus": base["focus"],
    }


def evaluate_resource_access(
    resource: str,
    *,
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: frozenset[str] | set[str] | None = None,
) -> AccessDecision:
    """Fail-closed plane, tenant, membership, and scope authorization."""
    spec = get_resource_spec(resource)

    def deny(code: str) -> AccessDecision:
        msg = DENIAL_MESSAGES[code]
        return AccessDecision(False, code, msg, _aria("denied", msg))

    if spec.plane is Plane.SHARED_CATALOG:
        if current_tenant_id is not None or membership is not None:
            raise ResourceFilterSecurityError(
                "tenant_context_on_shared_catalog",
                DENIAL_MESSAGES["tenant_context_on_shared_catalog"],
            )
        if scopes is not None and spec.required_scope not in scopes:
            return deny("missing_scope")
        msg = f"{spec.title} filters ready."
        return AccessDecision(True, None, msg, _aria("ready", msg))

    try:
        active_tenant = validate_tenant_id(current_tenant_id)
    except ContractValidationError as exc:
        raise ResourceFilterSecurityError("tenant_context_invalid", exc.message) from exc

    if scopes is not None and spec.required_scope not in scopes:
        return deny("missing_scope")
    if not isinstance(membership, Mapping):
        return deny("membership_missing")
    status = membership.get("status", "missing")
    if status not in MEMBERSHIP_STATUSES:
        raise ResourceFilterValidationError(
            "invalid_membership", f"unsupported membership status {status!r}"
        )
    if status == "revoked":
        return deny("membership_revoked")
    if status == "expired":
        return deny("membership_expired")
    if status == "missing":
        return deny("membership_missing")
    if membership.get("tenant_id") != active_tenant:
        return deny("tenant_mismatch")

    msg = f"{spec.title} filters ready."
    return AccessDecision(True, None, msg, _aria("ready", msg))


def _record_value(record: Mapping[str, Any], field_spec: FilterFieldSpec) -> Any:
    key = field_spec.record_key or field_spec.name
    return record.get(key)


def _record_matches_filter(
    record: Mapping[str, Any],
    flt: ValidatedFilter,
    field_spec: FilterFieldSpec,
) -> bool:
    raw = _record_value(record, field_spec)
    if raw is None:
        return False
    if field_spec.field_type == "utc":
        if not isinstance(raw, str):
            return False
        record_dt = _parse_instant(raw)
        bound_dt = _parse_instant(flt.value)
        if flt.operator == "after":
            return record_dt >= bound_dt
        return record_dt <= bound_dt
    if isinstance(raw, (list, tuple, set, frozenset)):
        return flt.value in {str(item).strip().lower() for item in raw}
    return str(raw).strip().lower() == flt.value


def project_public_record(resource: str, record: Mapping[str, Any]) -> dict[str, Any]:
    """Project a non-private view item without raw payloads or raw unit/tenant IDs."""
    spec = get_resource_spec(resource)
    projected: dict[str, Any] = {
        "resource": resource,
        "plane": spec.plane.value,
        "collection": spec.collection,
    }
    if "item_key" in record:
        projected["item_key"] = str(record["item_key"])
    if "display_name" in record:
        projected["display_name"] = record["display_name"]
    for field_name, field_spec in RESOURCE_GRAMMARS[resource].items():
        val = _record_value(record, field_spec)
        if field_spec.field_type == "utc" and isinstance(val, str):
            val = normalize_utc_timestamp(val)
        projected[field_name] = val
    if "unverified_fields" in record:
        projected["unverified_fields"] = list(record["unverified_fields"])
    if "compute_opt_in" in record:
        projected["compute_opt_in"] = record["compute_opt_in"]
    return projected


def filter_records(
    resource: str,
    records: Sequence[Mapping[str, Any]],
    filter_state: ValidatedFilterState,
    *,
    active_tenant_id: str | None = None,
) -> list[dict[str, Any]]:
    """Filter synthetic records deterministically inside the authorized plane."""
    spec = get_resource_spec(resource)
    if filter_state.resource != resource:
        raise ResourceFilterValidationError(
            "resource_mismatch", "filter state does not match target resource"
        )
    grammar = RESOURCE_GRAMMARS[resource]
    matched: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            raise ResourceFilterValidationError(
                "invalid_record", f"records[{index}] must be an object"
            )
        if spec.plane is Plane.PRIVATE_USER_DEVICE:
            if record.get("tenant_id") != active_tenant_id:
                raise ResourceFilterSecurityError(
                    "cross_tenant_record",
                    "record belongs to another tenant and cannot be filtered or rendered",
                )
        else:
            for forbidden in ("tenant_id", "device_id", "serial_number", "unit_serial"):
                if forbidden in record and record[forbidden] is not None:
                    raise ResourceFilterSecurityError(
                        "unit_record_in_shared_catalog",
                        "shared catalog records must not carry unit or tenant fields",
                    )

        if all(
            _record_matches_filter(record, flt, grammar[flt.name])
            for flt in filter_state.filters
        ):
            matched.append(project_public_record(resource, record))
    return matched


@dataclass(frozen=True)
class NavigationOutcome:
    """Result of navigating, resetting, or switching filters in a session."""

    resource: str
    url: str
    query: str
    filters: ValidatedFilterState
    chips: tuple[FilterChip, ...]
    dropped_filters: tuple[dict[str, str], ...]
    cursor_reset: bool
    access: AccessDecision
    announcement: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "url": self.url,
            "query": self.query,
            "active_count": self.filters.active_count,
            "filters": [f.to_dict() for f in self.filters.filters],
            "chips": [c.to_dict() for c in self.chips],
            "dropped_filters": list(self.dropped_filters),
            "cursor_reset": self.cursor_reset,
            "cursor_in_url": False,
            "access": {
                "status": "authorized" if self.access.allowed else "denied",
                "code": self.access.code,
                "message": self.access.message,
            },
            "announcement": self.announcement,
        }


class FilterSessionController:
    """Stateful dashboard controller preserving filter meaning across reset and navigation."""

    def __init__(
        self,
        *,
        resource: str = "inventory_devices",
        tenant_id: str | None = None,
        membership: Mapping[str, Any] | None = None,
        scopes: frozenset[str] | set[str] | None = None,
        default_filters: ValidatedFilterState | None = None,
    ) -> None:
        spec = get_resource_spec(resource)
        self.tenant_id = tenant_id
        self.membership = dict(membership) if membership is not None else None
        self.scopes = frozenset(scopes) if scopes is not None else None
        self.resource = resource
        self.default_filters = default_filters or ValidatedFilterState(resource=resource)
        if self.default_filters.resource != resource:
            raise ResourceFilterValidationError(
                "resource_mismatch", "default_filters must belong to the initial resource"
            )
        self.filter_state = self.default_filters
        self.view_state = parse_view_state(None)
        self.cursor: str | None = None
        self._private_cache: dict[str, dict[str, Any]] = {}
        self._history: list[ValidatedFilterState] = [self.filter_state]
        self._history_index: int = 0
        self.last_access = evaluate_resource_access(
            resource,
            current_tenant_id=tenant_id if spec.plane is Plane.PRIVATE_USER_DEVICE else None,
            membership=self.membership if spec.plane is Plane.PRIVATE_USER_DEVICE else None,
            scopes=self.scopes,
        )

    def _authorize_current(self, resource: str) -> AccessDecision:
        spec = get_resource_spec(resource)
        if spec.plane is Plane.SHARED_CATALOG:
            return evaluate_resource_access(
                resource,
                current_tenant_id=None,
                membership=None,
                scopes=self.scopes,
            )
        return evaluate_resource_access(
            resource,
            current_tenant_id=self.tenant_id,
            membership=self.membership,
            scopes=self.scopes,
        )

    def _push_history(self, state: ValidatedFilterState) -> None:
        if self._history[self._history_index] == state:
            return
        self._history = self._history[: self._history_index + 1]
        self._history.append(state)
        if len(self._history) > MAX_HISTORY_ENTRIES:
            self._history = self._history[-MAX_HISTORY_ENTRIES:]
        self._history_index = len(self._history) - 1

    def _outcome(
        self,
        *,
        access: AccessDecision,
        cursor_reset: bool,
        message: str,
        dropped_filters: tuple[dict[str, str], ...] = (),
    ) -> NavigationOutcome:
        if not access.allowed:
            return NavigationOutcome(
                resource=self.resource,
                url=get_resource_spec(self.resource).route,
                query="",
                filters=ValidatedFilterState(resource=self.resource),
                chips=(),
                dropped_filters=(),
                cursor_reset=cursor_reset,
                access=access,
                announcement=access.aria,
            )
        return NavigationOutcome(
            resource=self.resource,
            url=self.filter_state.to_url(),
            query=self.filter_state.to_query(),
            filters=self.filter_state,
            chips=self.filter_state.chips(),
            dropped_filters=dropped_filters,
            cursor_reset=cursor_reset,
            access=access,
            announcement=_aria("ready", message),
        )

    def apply_filters(self, query_or_params: str | Mapping[str, Any] | None) -> NavigationOutcome:
        """Validate and apply filters, resetting cursor while preserving valid state on error."""
        access = self._authorize_current(self.resource)
        self.last_access = access
        if not access.allowed:
            self.cursor = None
            return self._outcome(
                access=access,
                cursor_reset=True,
                message=access.message,
            )
        new_state = parse_resource_filters(self.resource, query_or_params)
        cursor_reset = new_state != self.filter_state or self.cursor is not None
        self.filter_state = new_state
        self.cursor = None
        self._push_history(new_state)
        count = new_state.active_count
        msg = "No filters active." if count == 0 else f"{count} filter(s) applied."
        return self._outcome(access=access, cursor_reset=True, message=msg)

    def remove_chip(self, chip_id: str) -> NavigationOutcome:
        """Remove one filter chip, preserving remaining filter meanings and resetting cursor."""
        access = self._authorize_current(self.resource)
        self.last_access = access
        if not access.allowed:
            self.cursor = None
            return self._outcome(access=access, cursor_reset=True, message=access.message)
        new_state = self.filter_state.without_chip(chip_id)
        self.filter_state = new_state
        self.cursor = None
        self._push_history(new_state)
        count = new_state.active_count
        msg = (
            "Filter removed. No filters active."
            if count == 0
            else f"Filter removed. {count} filter(s) active."
        )
        return self._outcome(access=access, cursor_reset=True, message=msg)

    def set_cursor(self, cursor: str | None) -> None:
        """Set in-memory pagination cursor (never persisted in URL)."""
        self.cursor = cursor

    def reset_pagination(self) -> NavigationOutcome:
        """Reset pagination cursor and sort/page_size while preserving active filter meaning."""
        access = self._authorize_current(self.resource)
        self.last_access = access
        self.cursor = None
        self.view_state = parse_view_state(None)
        return self._outcome(
            access=access,
            cursor_reset=True,
            message="Pagination reset; selected filters preserved.",
        )

    def reset_filters(self, *, to_empty: bool = False) -> NavigationOutcome:
        """Reset filters to resource default (or empty) and clear cursor, keeping view state."""
        access = self._authorize_current(self.resource)
        self.last_access = access
        if not access.allowed:
            self.cursor = None
            return self._outcome(access=access, cursor_reset=True, message=access.message)
        if to_empty or self.default_filters.resource != self.resource:
            new_state = ValidatedFilterState(resource=self.resource)
            msg = "All filters cleared."
        else:
            new_state = self.default_filters
            msg = (
                "Filters reset."
                if new_state.active_count == 0
                else "Filters reset to defaults."
            )
        self.filter_state = new_state
        self.cursor = None
        self._push_history(new_state)
        return self._outcome(access=access, cursor_reset=True, message=msg)

    def navigate(
        self,
        url: str,
        *,
        carry_compatible_filters: bool = False,
    ) -> NavigationOutcome:
        """Navigate to a resource URL, preserving validated/compatible filter meaning."""
        target_resource, raw_query = resolve_resource_from_url(url)
        access = self._authorize_current(target_resource)
        self.last_access = access
        self.cursor = None
        if not access.allowed:
            self.resource = target_resource
            self.filter_state = ValidatedFilterState(resource=target_resource)
            return self._outcome(access=access, cursor_reset=True, message=access.message)

        dropped: list[dict[str, str]] = []
        if raw_query:
            new_state = parse_resource_filters(target_resource, raw_query)
        elif carry_compatible_filters and self.filter_state.filters:
            target_grammar = RESOURCE_GRAMMARS[target_resource]
            source_plane = get_resource_spec(self.resource).plane
            target_plane = get_resource_spec(target_resource).plane
            kept_params: dict[str, str] = {}
            for flt in self.filter_state.filters:
                # Never carry private-plane filter values when crossing into shared_catalog
                # unless the field is explicitly in the target shared_catalog grammar and valid.
                candidate_spec = target_grammar.get(flt.name)
                if candidate_spec is None or flt.operator not in candidate_spec.operators:
                    dropped.append(
                        {
                            "name": flt.name,
                            "operator": flt.operator,
                            "reason": "unsupported_on_target_resource",
                        }
                    )
                    continue
                if source_plane is not target_plane and target_plane is Plane.SHARED_CATALOG:
                    # Only allow allowlisted enum taxonomy across plane boundaries.
                    if candidate_spec.field_type != "enum" or flt.value not in candidate_spec.values:
                        dropped.append(
                            {
                                "name": flt.name,
                                "operator": flt.operator,
                                "reason": "incompatible_across_plane",
                            }
                        )
                        continue
                if candidate_spec.field_type == "enum" and flt.value not in candidate_spec.values:
                    dropped.append(
                        {
                            "name": flt.name,
                            "operator": flt.operator,
                            "reason": "value_not_allowlisted_on_target",
                        }
                    )
                    continue
                kept_params[flt.query_key] = flt.value
            new_state = parse_resource_filters(target_resource, kept_params)
        else:
            new_state = ValidatedFilterState(resource=target_resource)

        self.resource = target_resource
        self.filter_state = new_state
        self._push_history(new_state)
        return self._outcome(
            access=access,
            cursor_reset=True,
            message=f"Navigated to {get_resource_spec(target_resource).title}.",
            dropped_filters=tuple(dropped),
        )

    def navigate_back(self) -> NavigationOutcome:
        """Move back in history, preserving selected filter meaning and re-authorizing."""
        if self._history_index <= 0:
            raise ResourceFilterValidationError("no_previous_history", "cannot navigate back")
        self._history_index -= 1
        target_state = self._history[self._history_index]
        self.resource = target_state.resource
        self.cursor = None
        access = self._authorize_current(self.resource)
        self.last_access = access
        if not access.allowed:
            self.filter_state = ValidatedFilterState(resource=self.resource)
            return self._outcome(access=access, cursor_reset=True, message=access.message)
        # Re-parse via URL roundtrip so meaning is verified against the contract.
        self.filter_state = parse_resource_url(target_state.to_url())
        return self._outcome(
            access=access,
            cursor_reset=True,
            message="Restored previous filter state.",
        )

    def navigate_forward(self) -> NavigationOutcome:
        """Move forward in history, preserving selected filter meaning and re-authorizing."""
        if self._history_index >= len(self._history) - 1:
            raise ResourceFilterValidationError("no_forward_history", "cannot navigate forward")
        self._history_index += 1
        target_state = self._history[self._history_index]
        self.resource = target_state.resource
        self.cursor = None
        access = self._authorize_current(self.resource)
        self.last_access = access
        if not access.allowed:
            self.filter_state = ValidatedFilterState(resource=self.resource)
            return self._outcome(access=access, cursor_reset=True, message=access.message)
        self.filter_state = parse_resource_url(target_state.to_url())
        return self._outcome(
            access=access,
            cursor_reset=True,
            message="Restored forward filter state.",
        )

    def swap_tenant(
        self,
        new_tenant_id: str,
        *,
        membership: Mapping[str, Any] | None = None,
        scopes: frozenset[str] | set[str] | None = None,
    ) -> NavigationOutcome:
        """Switch session tenant: purge private cache & cursor, re-authorize, preserve URL-safe non-private filters."""
        validated = validate_tenant_id(new_tenant_id)
        self._private_cache.clear()
        self.cursor = None
        self.tenant_id = validated
        if membership is not None:
            self.membership = dict(membership)
        if scopes is not None:
            self.scopes = frozenset(scopes)
        spec = get_resource_spec(self.resource)
        if spec.plane is Plane.SHARED_CATALOG:
            access = evaluate_resource_access(
                self.resource,
                current_tenant_id=None,
                membership=None,
                scopes=self.scopes,
            )
        else:
            access = evaluate_resource_access(
                self.resource,
                current_tenant_id=self.tenant_id,
                membership=self.membership,
                scopes=self.scopes,
            )
        self.last_access = access
        return self._outcome(
            access=access,
            cursor_reset=True,
            message="Tenant switched; private cache purged." if access.allowed else access.message,
        )


def _error_for(http_status: int | None, code: str | None) -> dict[str, Any]:
    if code is not None:
        spec = ERROR_CATALOG.get(code)
        if spec is None:
            raise ResourceFilterSecurityError("unknown_error_code", f"{code!r} is not canonical")
        if http_status is not None and spec.http_status != http_status:
            raise ResourceFilterSecurityError(
                "ambiguous_error_mapping",
                f"{code} requires {spec.http_status}, got {http_status}",
            )
        return {
            "code": code,
            "http_status": spec.http_status,
            "message": spec.default_message,
            "retryable": spec.retryable,
        }
    default_code = DEFAULT_STATUS_CODE.get(http_status)
    if default_code is not None:
        spec = ERROR_CATALOG[default_code]
        return {
            "code": default_code,
            "http_status": spec.http_status,
            "message": spec.default_message,
            "retryable": spec.retryable,
        }
    return {
        "code": None,
        "http_status": http_status,
        "message": "The request could not be completed.",
        "retryable": False,
    }


def _boundary_state(
    *,
    access: AccessDecision,
    item_count: int,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
) -> dict[str, Any]:
    if not access.allowed:
        return {
            "status": "denied",
            "aria_busy": False,
            "error": _error_for(403, "UAD_AUTH_FORBIDDEN"),
            "announcement": access.aria,
        }
    if loading:
        status = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        return {
            "status": status,
            "aria_busy": True,
            "error": None,
            "announcement": _aria(status, shell_a11y.safe_message(status)),
        }
    if http_status != 200:
        err = _error_for(http_status, error_code)
        status = "denied" if http_status in DENIED_HTTP_STATUSES else "error"
        return {
            "status": status,
            "aria_busy": False,
            "error": err,
            "announcement": _aria(status, err["message"]),
        }
    status = "ready" if item_count > 0 else "empty"
    msg = (
        f"Showing {item_count} matching record(s)."
        if item_count > 0
        else "No records match the selected filters."
    )
    return {
        "status": status,
        "aria_busy": False,
        "error": None,
        "announcement": _aria(status, msg),
    }


def build_filter_view(
    *,
    resource: str,
    query_or_params: str | Mapping[str, Any] | None = None,
    records: Sequence[Mapping[str, Any]] = (),
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: frozenset[str] | set[str] | None = None,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
) -> dict[str, Any]:
    """Build the complete E15-14 filter bar + validated state + filtered items document."""
    spec = get_resource_spec(resource)
    access = evaluate_resource_access(
        resource,
        current_tenant_id=current_tenant_id,
        membership=membership,
        scopes=scopes,
    )

    a11y_doc = shell_a11y.a11y_contract()
    a11y_doc["filter_bar"] = {
        "id": FILTER_BAR_ID,
        "role": "search",
        "aria_label": f"{spec.title} filters",
        "reset_button_label": "Reset filters",
        "clear_button_label": "Clear all filters",
        "target_size_px": shell_a11y.TARGET_SIZE_PX,
        "non_color_only": True,
        "keyboard": list(shell_a11y.KEYBOARD),
    }

    capabilities = {
        "read_only": True,
        "passive_only": True,
        "compute_opt_in_required": True,
        "actions": [],
    }

    if not access.allowed:
        boundary = _boundary_state(access=access, item_count=0)
        return {
            "contract_version": CONTRACT_VERSION,
            "resource": resource,
            "route": spec.route,
            "plane": spec.plane.value,
            "collection": spec.collection,
            "page_title": PAGE_TITLE,
            "heading_id": PAGE_HEADING_ID,
            "landmark": MAIN_LANDMARK,
            "access": {
                "status": "denied",
                "code": access.code,
                "message": access.message,
                "aria": access.aria,
            },
            "boundary": boundary,
            "a11y": a11y_doc,
            "capabilities": capabilities,
            "url_state": {
                "query": "",
                "url": spec.route,
                "cursor_in_url": False,
                "has_cursor": False,
            },
            "available_filters": [],
            "filters": [],
            "chips": [],
            "items": [],
        }

    filter_state = parse_resource_filters(resource, query_or_params)
    chips = filter_state.chips()

    if loading or http_status != 200:
        items: list[dict[str, Any]] = []
    else:
        items = filter_records(
            resource,
            records,
            filter_state,
            active_tenant_id=current_tenant_id,
        )

    boundary = _boundary_state(
        access=access,
        item_count=len(items),
        loading=loading,
        elapsed_ms=elapsed_ms,
        http_status=http_status,
        error_code=error_code,
    )

    available = [
        {
            "name": fspec.name,
            "field_label": fspec.field_label,
            "type": fspec.field_type,
            "operators": list(fspec.operators),
            "values": list(fspec.values),
        }
        for fspec in RESOURCE_GRAMMARS[resource].values()
    ]

    return {
        "contract_version": CONTRACT_VERSION,
        "resource": resource,
        "route": spec.route,
        "plane": spec.plane.value,
        "collection": spec.collection,
        "page_title": PAGE_TITLE,
        "heading_id": PAGE_HEADING_ID,
        "landmark": MAIN_LANDMARK,
        "access": {
            "status": "authorized",
            "code": None,
            "message": access.message,
            "aria": access.aria,
        },
        "boundary": boundary,
        "a11y": a11y_doc,
        "capabilities": capabilities,
        "url_state": {
            "query": filter_state.to_query(),
            "url": filter_state.to_url(),
            "cursor_in_url": False,
            "has_cursor": False,
        },
        "available_filters": available,
        "filters": [item.to_dict() for item in filter_state.filters],
        "chips": [chip.to_dict() for chip in chips],
        "items": items,
    }


def render_resource_table() -> str:
    """Render the resource plane and collection matrix as Markdown."""
    lines = [
        "| resource | route | plane | collection | required scope |",
        "|---|---|---|---|---|",
    ]
    for spec in RESOURCE_SPECS.values():
        lines.append(
            f"| `{spec.resource}` | `{spec.route}` | {spec.plane.value} | "
            f"`{spec.collection}` | `{spec.required_scope}` |"
        )
    return "\n".join(lines)


def render_grammar_table() -> str:
    """Render the complete allowlisted filter grammar across resources as Markdown."""
    lines = [
        "| resource | filter | type | operators | allowed values |",
        "|---|---|---|---|---|",
    ]
    for resource, grammar in RESOURCE_GRAMMARS.items():
        for fspec in grammar.values():
            ops = ", ".join(f"`{op}`" for op in fspec.operators)
            vals = (
                ", ".join(f"`{v}`" for v in fspec.values)
                if fspec.values
                else "non-private slug (`a-z0-9._/-`)" if fspec.field_type == "string" else "UTC ISO-8601 (`Z` / offset)"
            )
            lines.append(
                f"| `{resource}` | `{fspec.name}` | `{fspec.field_type}` | {ops} | {vals} |"
            )
    return "\n".join(lines)


def render_boundary_table() -> str:
    """Render the boundary state table as Markdown."""
    rows = [
        ("loading", "loading=True, elapsed_ms=400", "loading", "polite", "True"),
        ("slow", "loading=True, elapsed_ms=1500", "slow", "polite", "True"),
        ("ready", "http_status=200, item_count=1", "ready", "polite", "False"),
        ("empty", "http_status=200, item_count=0", "empty", "polite", "False"),
        ("denied-403", "membership=revoked / missing scope", "denied", "assertive", "False"),
        ("error-503", "http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE", "error", "assertive", "False"),
        ("error-400", "http_status=400, code=UAD_REQ_INVALID_FORMAT", "error", "assertive", "False"),
    ]
    lines = [
        "| state | input | boundary | politeness | aria_busy |",
        "|---|---|---|---|---|",
    ]
    for state, inp, boundary, politeness, busy in rows:
        lines.append(f"| `{state}` | {inp} | {boundary} | {politeness} | {busy} |")
    return "\n".join(lines)


def load_fixture(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
