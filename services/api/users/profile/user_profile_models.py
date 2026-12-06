"""Typed profile and preference models for the self-profile API (E13-04).

Stdlib only (Python 3.12+). A profile record is tenant-scoped and keyed by the
opaque platform principal ID from the E07 user identity model. Preferences are
a documented allowlist with typed values and defaults; everything else is not
updatable here.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any


@dataclass(frozen=True)
class PreferenceSpec:
    """One documented, user-settable preference."""

    name: str
    kind: str
    default: Any
    description: str
    values: tuple[str, ...] | None = None
    minimum: int | None = None
    maximum: int | None = None
    pattern: str | None = None

    def validate(self, value: Any) -> str | None:
        """Return a refusal reason, or None when the value is valid."""
        if self.kind == "enum":
            if not isinstance(value, str) or value not in (self.values or ()):
                return f"{self.name} must be one of {list(self.values or ())}"
            return None
        if self.kind == "bool":
            if not isinstance(value, bool):
                return f"{self.name} must be a boolean"
            return None
        if self.kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                return f"{self.name} must be an integer"
            if self.minimum is not None and value < self.minimum:
                return f"{self.name} must be >= {self.minimum}"
            if self.maximum is not None and value > self.maximum:
                return f"{self.name} must be <= {self.maximum}"
            return None
        if self.kind == "string":
            if not isinstance(value, str) or not value:
                return f"{self.name} must be a non-empty string"
            if self.pattern is not None and not re.fullmatch(self.pattern, value):
                return f"{self.name} does not match {self.pattern}"
            return None
        return f"{self.name} has an unknown preference kind"

    def row(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "default": self.default,
            "values": list(self.values) if self.values else None,
            "minimum": self.minimum,
            "maximum": self.maximum,
            "pattern": self.pattern,
            "description": self.description,
        }


PREFERENCES: tuple[PreferenceSpec, ...] = (
    PreferenceSpec(
        "theme",
        "enum",
        "system",
        "Color theme for the dashboard.",
        values=("system", "light", "dark"),
    ),
    PreferenceSpec(
        "density",
        "enum",
        "comfortable",
        "Row density for tables.",
        values=("comfortable", "compact"),
    ),
    PreferenceSpec(
        "items_per_page",
        "int",
        50,
        "Rows per page in list views.",
        minimum=10,
        maximum=200,
    ),
    PreferenceSpec(
        "notifications_email",
        "bool",
        False,
        "Send account notifications by email.",
    ),
    PreferenceSpec(
        "timezone",
        "string",
        "UTC",
        "IANA time zone name used for timestamps.",
        pattern=r"^[A-Za-z0-9_+\-/]{1,64}$",
    ),
    PreferenceSpec(
        "locale",
        "string",
        "en",
        "BCP 47 language tag used for formatting.",
        pattern=r"^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$",
    ),
)
PREFERENCE_BY_NAME = {spec.name: spec for spec in PREFERENCES}
DEFAULT_PREFERENCES = {spec.name: spec.default for spec in PREFERENCES}


@dataclass(frozen=True)
class ProfileRecord:
    """Server-side profile row: tenant-scoped, versioned, never a catalog row."""

    principal_id: str
    tenant_id: str
    display_name: str
    email: str | None
    preferences: dict[str, Any]
    version: int
    updated_at: str


@dataclass(frozen=True)
class ProfileResponse:
    """One API response: status, headers and a JSON document."""

    http_status: int
    headers: dict[str, str]
    document: dict[str, Any]
