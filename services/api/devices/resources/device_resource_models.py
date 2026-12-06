"""Device resource read models (`UAD-E13-WP06-T01` / `#965`).

Standard library only (Python 3.12+). A device is identified by its immutable
device UUID, never by display name; the last observation is served as a scoped
canonical envelope without raw payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class DeviceStatus(str, Enum):
    UNOBSERVED = "unobserved"  # enrolled but never observed
    ONLINE = "online"  # observed within the freshness window
    OFFLINE = "offline"  # last observation is stale


ACTIVE_ENROLLMENT_STATUSES = frozenset({"issued", "redeemed", "enrolled", "registered"})
DELETED_ENROLLMENT_STATUSES = frozenset({"revoked", "expired", "deleted"})


@dataclass(frozen=True)
class DeviceSummary:
    """One enrolled device with its scoped last observation and status."""

    device_id: str  # immutable UUID
    tenant_id: str
    display_name: str
    enrollment_id: str
    status: DeviceStatus
    last_observation: dict[str, Any] | None
    last_observed_at: str | None
    last_ingested_at: str | None


@dataclass(frozen=True)
class DeviceListResponse:
    """One API response: status, headers and a JSON document."""

    http_status: int
    headers: dict[str, str]
    document: dict[str, Any]
