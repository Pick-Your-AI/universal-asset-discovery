"""Read models for installation sightings (E13-11).

Stdlib only (Python 3.12+). An installation is a software identity on one
device profile; sightings are snapshots (complete or partial) or explicit
uninstall events. The state is derived, never stored.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

STATES = ("observed", "removed", "unknown")
UNCERTAINTY_LEVELS = ("low", "medium", "high")
PROFILE_KINDS = ("user", "system")
SNAPSHOT_COVERAGES = ("complete", "partial")
SIGHTING_KINDS = ("snapshot", "uninstall")

UNCERTAINTY_PARTIAL_SNAPSHOT = "partial_snapshot_absence"
UNCERTAINTY_PERMISSION = "permission_denied"
UNCERTAINTY_STALE = "stale_observation"
UNCERTAINTY_CONFLICT = "conflicting_evidence"
UNCERTAINTY_NEVER = "never_observed"
UNCERTAINTY_STALE_REMOVAL = "stale_removal"
UNCERTAINTY_EXPLICIT_UNINSTALL = "explicit_uninstall"


@dataclass(frozen=True)
class Sighting:
    """One recorded snapshot or uninstall event."""

    kind: str
    at: str
    snapshot_id: str | None
    coverage: str | None
    present: bool | None
    version: str | None
    reason: str | None


@dataclass(frozen=True)
class InstallationRecord:
    """One software identity on one device profile."""

    installation_id: str
    tenant_id: str
    device_id: str
    profile_kind: str
    profile_id: str
    software_name: str
    software_publisher: str | None
    software_bundle_id: str | None
    software_purl: str | None
    package_manager: str | None
    source_id: str
    source_namespace: str
    collector_version: str
    sightings: tuple[Sighting, ...]


@dataclass(frozen=True)
class InstallationState:
    """Derived presence state with dates and uncertainty."""

    state: str
    first_observed_at: str | None
    last_observed_at: str | None
    removed_at: str | None
    last_snapshot_at: str | None
    current_version: str | None
    previous_versions: tuple[str, ...]
    upgraded: bool
    uncertainty_level: str
    uncertainty_reasons: tuple[str, ...]
    removal_implied: bool
    coverage: str


@dataclass(frozen=True)
class InstallationResponse:
    """One API response: status, headers and a JSON document."""

    http_status: int
    headers: dict[str, str]
    document: dict[str, Any]
