"""Capability registration contract (#346, UAD-E03-WP17-T01).

Registers collector capabilities by an explicit manifest plus consent before
scheduling: platform, plugin version, permissions and observable source
features. Validation is fail-closed — unapproved collectors, version-
incompatible plugins, unsigned descriptors, read denials, missing or
revoked consent, unapproved capabilities and unknown versions produce no
registration and never a false supported capability. Workload capabilities
are never registered by implication: this passive contract refuses any
capability outside the approved passive set outright.

Standard library only (Python 3.12+).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import total_ordering
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

SUPPORTED = "supported"
UNSUPPORTED = "unsupported"
UNKNOWN = "unknown"
CAPABILITY_STATES = (SUPPORTED, UNSUPPORTED, UNKNOWN)

UNKNOWN_VERSION_TOKENS = ("", "unknown", "?", "none", "null")
WORKLOAD_CAPABILITY_PREFIXES = ("workload.", "compute.")


class CapabilityRegistrationError(ValueError):
    """Raised on a malformed manifest or document."""


@total_ordering
@dataclass(frozen=True)
class PluginVersion:
    major: int
    minor: int
    patch: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    def __lt__(self, other: "PluginVersion") -> bool:
        return (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, PluginVersion)
            and (self.major, self.minor, self.patch) == (other.major, other.minor, other.patch)
        )

    @classmethod
    def parse(cls, value: str) -> "PluginVersion | None":
        if not isinstance(value, str) or value.strip().lower() in UNKNOWN_VERSION_TOKENS:
            return None
        parts = value.strip().split(".")
        if len(parts) != 3:
            return None
        try:
            parsed = [int(part) for part in parts]
        except ValueError:
            return None
        if any(part < 0 for part in parsed):
            return None
        return cls(*parsed)


#: Published approval matrix: approved version windows, observable (passive)
#: source features and the permissions a registration must hold.
APPROVED_COLLECTORS: dict[str, dict] = {
    "bastet-collector": {
        "since": "1.0.0",
        "until": None,
        "capabilities": ("passive.cpu", "passive.gpu", "passive.health"),
        "required_permissions": ("read:passive",),
    },
    "generic-http-collector": {
        "since": "1.3.0",
        "until": "2.0.0",
        "capabilities": ("passive.http.inventory",),
        "required_permissions": ("read:http",),
    },
}


@dataclass(frozen=True)
class CapabilityManifest:
    collector_name: str
    collector_version: str
    platform: str
    capabilities: tuple[str, ...]
    consent_event_id: str
    source_contract_version: str
    permissions: frozenset[str] = frozenset()
    signed: bool = False
    signature_ref: str | None = None
    unverified: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "capabilities", tuple(self.capabilities))
        object.__setattr__(self, "permissions", frozenset(self.permissions))


@dataclass(frozen=True)
class RegistrationOutcome:
    registered: bool
    reason: str | None = None
    granted: tuple[str, ...] = ()


@dataclass(frozen=True)
class Registration:
    collector_name: str
    collector_version: str
    granted: tuple[str, ...]
    consent_event_id: str


class CapabilityRegistry:
    """Explicit manifest + consent registration; fail-closed throughout."""

    def __init__(self, approved: dict[str, dict] | None = None, consent_states: dict[str, str] | None = None) -> None:
        self._approved = approved if approved is not None else APPROVED_COLLECTORS
        self._consent = dict(consent_states or {})
        self._registrations: dict[str, list[Registration]] = {}

    def register(self, manifest: CapabilityManifest | dict) -> RegistrationOutcome:
        if isinstance(manifest, dict):
            manifest = CapabilityManifest(**manifest)
        if not isinstance(manifest, CapabilityManifest):
            raise CapabilityRegistrationError("manifest must be a CapabilityManifest or an object")
        if not manifest.collector_name or not manifest.platform:
            return RegistrationOutcome(False, reason="incomplete_manifest")
        if not manifest.capabilities:
            return RegistrationOutcome(False, reason="no_capabilities_declared")
        if not manifest.consent_event_id:
            return RegistrationOutcome(False, reason="consent_missing")

        version = PluginVersion.parse(manifest.collector_version)
        if version is None:
            return RegistrationOutcome(False, reason="version_unknown")

        approval = self._approved.get(manifest.collector_name)
        if approval is None:
            return RegistrationOutcome(False, reason="unapproved_collector")

        since = PluginVersion.parse(approval["since"])
        until = PluginVersion.parse(approval["until"]) if approval.get("until") else None
        if since is None or version < since or (until is not None and version >= until):
            return RegistrationOutcome(False, reason="version_incompatible")

        if not manifest.signed:
            return RegistrationOutcome(False, reason="unsigned_descriptor")

        consent_state = self._consent.get(manifest.consent_event_id)
        if consent_state != "active":
            return RegistrationOutcome(False, reason=f"consent_not_active:{consent_state or 'missing'}")

        missing_permissions = sorted(set(approval["required_permissions"]) - set(manifest.permissions))
        if missing_permissions:
            return RegistrationOutcome(False, reason="permission_denied:" + ",".join(missing_permissions))

        approved_capabilities = set(approval["capabilities"])
        for capability in manifest.capabilities:
            if capability.startswith(WORKLOAD_CAPABILITY_PREFIXES) or capability not in approved_capabilities:
                return RegistrationOutcome(False, reason=f"capability_not_approved:{capability}")

        granted = tuple(sorted(set(manifest.capabilities) & approved_capabilities))
        entries = self._registrations.setdefault(manifest.collector_name, [])
        for index, existing in enumerate(entries):
            if existing.collector_version == manifest.collector_version:
                # Update rule: a re-registration of the same plugin version
                # replaces that version's granted set.
                entries[index] = Registration(
                    manifest.collector_name, manifest.collector_version, granted, manifest.consent_event_id
                )
                return RegistrationOutcome(True, granted=granted)
        entries.append(
            Registration(manifest.collector_name, manifest.collector_version, granted, manifest.consent_event_id)
        )
        return RegistrationOutcome(True, granted=granted)

    def registrations(self, collector_name: str) -> tuple[Registration, ...]:
        return tuple(self._registrations.get(collector_name, ()))

    def granted_capabilities(self, collector_name: str) -> tuple[str, ...]:
        granted: set[str] = set()
        for registration in self.registrations(collector_name):
            granted.update(registration.granted)
        return tuple(sorted(granted))

    def capability_states(self, collector_name: str) -> dict[str, str]:
        """Per approved capability: supported/unsupported/unknown.

        unknown = the collector has no registration at all; supported =
        granted by at least one registered version; unsupported = approved
        but never granted.
        """
        approval = self._approved.get(collector_name)
        states: dict[str, str] = {}
        if approval is None:
            return states
        granted = set(self.granted_capabilities(collector_name))
        registrations = self.registrations(collector_name)
        for capability in approval["capabilities"]:
            if capability in granted:
                states[capability] = SUPPORTED
            elif registrations:
                states[capability] = UNSUPPORTED
            else:
                states[capability] = UNKNOWN
        return states

    def revoke_consent(self, consent_event_id: str) -> None:
        self._consent[consent_event_id] = "revoked"
        for name, entries in list(self._registrations.items()):
            self._registrations[name] = [
                entry for entry in entries if entry.consent_event_id != consent_event_id
            ]

    def to_document(self) -> dict:
        return {
            "schema_version": CONTRACT_VERSION_STR,
            "consent_states": dict(self._consent),
            "registrations": [
                {
                    "collector_name": entry.collector_name,
                    "collector_version": entry.collector_version,
                    "granted": list(entry.granted),
                    "consent_event_id": entry.consent_event_id,
                }
                for entries in self._registrations.values()
                for entry in entries
            ],
        }


def validate_document(document: Any) -> list[str]:
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["document must be an object"]
    if document.get("schema_version") != CONTRACT_VERSION_STR:
        problems.append(f"schema_version must be {CONTRACT_VERSION_STR!r}")
    if not isinstance(document.get("consent_states"), dict):
        problems.append("consent_states must be an object")
    registrations = document.get("registrations")
    if not isinstance(registrations, list):
        problems.append("registrations must be an array")
    else:
        for index, entry in enumerate(registrations):
            if not isinstance(entry, dict):
                problems.append(f"registrations[{index}] must be an object")
                continue
            for field in ("collector_name", "collector_version", "consent_event_id"):
                if not isinstance(entry.get(field), str) or not entry[field]:
                    problems.append(f"registrations[{index}].{field} must be a non-empty string")
            if not isinstance(entry.get("granted"), list) or not all(
                isinstance(item, str) for item in entry.get("granted", [])
            ):
                problems.append(f"registrations[{index}].granted must be an array of strings")
    return problems


def load_document(document: dict, approved: dict[str, dict] | None = None) -> CapabilityRegistry:
    problems = validate_document(document)
    if problems:
        raise CapabilityRegistrationError("; ".join(problems))
    registry = CapabilityRegistry(approved=approved, consent_states=document["consent_states"])
    for entry in document["registrations"]:
        registry._registrations.setdefault(entry["collector_name"], []).append(
            Registration(
                collector_name=entry["collector_name"],
                collector_version=entry["collector_version"],
                granted=tuple(entry["granted"]),
                consent_event_id=entry["consent_event_id"],
            )
        )
    return registry
