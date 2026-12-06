"""Software installation observations contract (#516, UAD-E07-WP11-T01).

Tracks per-device software install/upgrade/uninstall sightings with source
namespace, package, version/build/architecture, device and time, profile
scope (user vs system), and explicit partial-snapshot uncertainty. Explicit
removals are preserved separately from missing scan evidence: absence from a
partial scan NEVER deletes or removes install state. user_data keeps the
sightings and an optional software-catalog link — catalog software
definitions are never duplicated inside user_data.

Standard library only (Python 3.12+).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

SIGHTING_KINDS = ("install", "upgrade", "uninstall")
SCOPES = ("user", "system")

SIGHTING_REQUIRED_FIELDS = (
    "sighting_id",
    "source_namespace",
    "package",
    "kind",
    "scope",
    "observed_at",
)
SIGHTING_OPTIONAL_FIELDS = (
    "version",
    "build",
    "architecture",
    "previous_version",
    "catalog_link",
    "partial_snapshot",
    "unverified",
    "provenance",
)
SIGHTING_FIELDS = SIGHTING_REQUIRED_FIELDS + SIGHTING_OPTIONAL_FIELDS
DOCUMENT_FIELDS = ("schema_version", "device_key", "sightings")

#: Catalog definition keys that user_data must never duplicate; sightings
#: link to the software_catalog via `catalog_link` instead.
FORBIDDEN_CATALOG_DEFINITION_KEYS = (
    "name",
    "vendor",
    "publisher",
    "description",
    "license",
    "license_url",
    "homepage",
    "website",
    "download_url",
    "category",
)


class SoftwareObservationError(ValueError):
    """Raised on a malformed sighting or document."""


@dataclass(frozen=True)
class SoftwareSighting:
    sighting_id: str
    source_namespace: str
    package: str
    kind: str
    scope: str
    observed_at: str
    version: str | None = None
    build: str | None = None
    architecture: str | None = None
    previous_version: str | None = None
    catalog_link: str | None = None
    partial_snapshot: bool = False
    unverified: bool = True
    provenance: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "provenance", tuple(self.provenance))

    def to_dict(self) -> dict:
        return {
            "sighting_id": self.sighting_id,
            "source_namespace": self.source_namespace,
            "package": self.package,
            "kind": self.kind,
            "scope": self.scope,
            "observed_at": self.observed_at,
            "version": self.version,
            "build": self.build,
            "architecture": self.architecture,
            "previous_version": self.previous_version,
            "catalog_link": self.catalog_link,
            "partial_snapshot": self.partial_snapshot,
            "unverified": self.unverified,
            "provenance": list(self.provenance),
        }

    def identity(self) -> tuple[str, str, str, str | None]:
        """Installation identity: namespace + package + scope + architecture.

        Coexisting architectures are distinct identities; upgrades share the
        identity of the install they update; an uninstall targets exactly
        one identity and leaves the others untouched.
        """
        return (self.source_namespace, self.package, self.scope, self.architecture)


def find_catalog_definition_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in FORBIDDEN_CATALOG_DEFINITION_KEYS:
                found.append(str(key))
            found.extend(find_catalog_definition_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_catalog_definition_keys(item))
    return sorted(set(found))


def validate_sighting(sighting: Any) -> list[str]:
    problems: list[str] = []
    if not isinstance(sighting, dict):
        return ["sighting must be an object"]
    unknown = sorted(set(sighting) - set(SIGHTING_FIELDS))
    if unknown:
        problems.append(f"unknown sighting fields: {', '.join(unknown)}")
    for field in SIGHTING_REQUIRED_FIELDS:
        if not isinstance(sighting.get(field), str) or not sighting[field]:
            problems.append(f"sighting {field} must be a non-empty string")
    if sighting.get("kind") not in SIGHTING_KINDS:
        problems.append(f"kind must be one of {', '.join(SIGHTING_KINDS)}")
    if sighting.get("scope") not in SCOPES:
        problems.append(f"scope must be one of {', '.join(SCOPES)}")
    for field in ("version", "build", "architecture", "previous_version", "catalog_link"):
        value = sighting.get(field)
        if value is not None and not isinstance(value, str):
            problems.append(f"{field} must be a string or null")
    for field in ("partial_snapshot", "unverified"):
        if not isinstance(sighting.get(field, False), bool):
            problems.append(f"{field} must be boolean")
    if isinstance(sighting.get("provenance"), list):
        if not all(isinstance(item, str) for item in sighting["provenance"]):
            problems.append("provenance entries must be strings")
    elif sighting.get("provenance") is not None:
        problems.append("provenance must be an array")
    if sighting.get("kind") == "upgrade" and sighting.get("previous_version") is None and not sighting.get("partial_snapshot"):
        problems.append("upgrade sighting requires previous_version unless the snapshot is partial")
    definition_keys = find_catalog_definition_keys(sighting)
    if definition_keys:
        problems.append("catalog definition keys not allowed in user_data: " + ", ".join(definition_keys))
    return problems


def validate_document(document: Any) -> list[str]:
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["document must be an object"]
    unknown = sorted(set(document) - set(DOCUMENT_FIELDS))
    if unknown:
        problems.append(f"unknown document fields: {', '.join(unknown)}")
    if document.get("schema_version") != CONTRACT_VERSION_STR:
        problems.append(f"schema_version must be {CONTRACT_VERSION_STR!r}")
    if not isinstance(document.get("device_key"), str) or not document["device_key"]:
        problems.append("device_key must be a non-empty string")
    sightings = document.get("sightings")
    if not isinstance(sightings, list):
        problems.append("sightings must be an array")
    else:
        seen_ids: set[str] = set()
        for index, sighting in enumerate(sightings):
            for message in validate_sighting(sighting):
                problems.append(f"sightings[{index}]: {message}")
            if isinstance(sighting, dict) and sighting.get("sighting_id") in seen_ids:
                problems.append(f"sightings[{index}]: duplicate sighting_id {sighting['sighting_id']!r}")
            if isinstance(sighting, dict) and isinstance(sighting.get("sighting_id"), str):
                seen_ids.add(sighting["sighting_id"])
    definition_keys = find_catalog_definition_keys(document)
    if definition_keys:
        problems.append("catalog definition keys not allowed in user_data: " + ", ".join(definition_keys))
    return problems


class DeviceSoftwareLedger:
    """Per-device sighting ledger; removals and partial scans stay explicit."""

    def __init__(self) -> None:
        self._devices: dict[str, list[SoftwareSighting]] = {}

    def add_sighting(self, device_key: str, sighting: dict | SoftwareSighting) -> SoftwareSighting:
        if not isinstance(device_key, str) or not device_key:
            raise SoftwareObservationError("device_key must be a non-empty string")
        if isinstance(sighting, SoftwareSighting):
            problems = validate_sighting(sighting.to_dict())
            parsed = sighting
        elif isinstance(sighting, dict):
            problems = validate_sighting(sighting)
            parsed = SoftwareSighting(
                **{field: sighting[field] for field in SIGHTING_REQUIRED_FIELDS},
                **{field: sighting[field] for field in SIGHTING_OPTIONAL_FIELDS if field in sighting},
            )
        else:
            raise SoftwareObservationError("sighting must be a SoftwareSighting or an object")
        if problems:
            raise SoftwareObservationError("; ".join(problems))
        entries = self._devices.setdefault(device_key, [])
        if any(existing.sighting_id == parsed.sighting_id for existing in entries):
            raise SoftwareObservationError(f"duplicate sighting_id {parsed.sighting_id!r}")
        entries.append(parsed)
        return parsed

    def snapshot(self, device_key: str, sightings: list, *, partial: bool = False) -> None:
        """Full snapshots replace the device list; partial snapshots merge.

        A partial snapshot only ADDS sightings: it never deletes anything
        and never infers removals from missing scan evidence.
        """
        if not isinstance(sightings, list):
            raise SoftwareObservationError("snapshot sightings must be a list")
        parsed: list[SoftwareSighting] = []
        for sighting in sightings:
            parsed.append(self._validate_and_build(sighting))
        existing = self._devices.get(device_key, [])
        if partial:
            known = {sighting.sighting_id for sighting in existing}
            self._devices[device_key] = existing + [
                sighting for sighting in parsed if sighting.sighting_id not in known
            ]
        else:
            self._devices[device_key] = parsed

    def _validate_and_build(self, sighting: dict | SoftwareSighting) -> SoftwareSighting:
        if isinstance(sighting, SoftwareSighting):
            problems = validate_sighting(sighting.to_dict())
            parsed = sighting
        elif isinstance(sighting, dict):
            problems = validate_sighting(sighting)
            parsed = SoftwareSighting(
                **{field: sighting[field] for field in SIGHTING_REQUIRED_FIELDS},
                **{field: sighting[field] for field in SIGHTING_OPTIONAL_FIELDS if field in sighting},
            )
        else:
            raise SoftwareObservationError("sighting must be a SoftwareSighting or an object")
        if problems:
            raise SoftwareObservationError("; ".join(problems))
        return parsed

    def sightings(self, device_key: str) -> tuple[SoftwareSighting, ...]:
        return tuple(self._devices.get(device_key, ()))

    def current_installs(self, device_key: str) -> dict[tuple, bool]:
        """Latest state per installation identity, in event order."""
        state: dict[tuple, bool] = {}
        for sighting in self.sightings(device_key):
            if sighting.kind == "uninstall":
                state[sighting.identity()] = False
            elif sighting.kind in ("install", "upgrade"):
                state[sighting.identity()] = True
        return state

    def installed_identities(self, device_key: str) -> tuple[dict, ...]:
        return tuple(
            {
                "source_namespace": identity[0],
                "package": identity[1],
                "scope": identity[2],
                "architecture": identity[3],
            }
            for identity, installed in self.current_installs(device_key).items()
            if installed
        )

    def explicit_removals(self, device_key: str) -> tuple[SoftwareSighting, ...]:
        """Explicit uninstall sightings, kept separate from scan evidence."""
        return tuple(s for s in self.sightings(device_key) if s.kind == "uninstall")

    def scope_stats(self, device_key: str) -> dict[str, int]:
        stats = {"user": 0, "system": 0}
        for identity in self.installed_identities(device_key):
            stats[identity["scope"]] += 1
        return stats

    def to_document(self, device_key: str) -> dict:
        return {
            "schema_version": CONTRACT_VERSION_STR,
            "device_key": device_key,
            "sightings": [sighting.to_dict() for sighting in self._devices.get(device_key, ())],
        }


def load_document(document: dict) -> DeviceSoftwareLedger:
    problems = validate_document(document)
    if problems:
        raise SoftwareObservationError("; ".join(problems))
    ledger = DeviceSoftwareLedger()
    for sighting in document.get("sightings", []):
        ledger.add_sighting(document["device_key"], sighting)
    return ledger
