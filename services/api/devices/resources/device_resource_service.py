"""Device resource service: list enrolled devices and their scoped status (#965).

Standard library only (Python 3.12+). Lists are tenant-scoped and paginated
with the E13 opaque signed cursor (bound to tenant + resource). Devices are
keyed by immutable device UUID, so two tenants with the same display name are
distinct devices and ownership never moves silently. Deleted enrollments are
excluded. ``unobserved`` is distinct from ``offline`` (stale last observation).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from services.api.architecture.contracts import api_errors, pagination

from .device_resource_models import (
    ACTIVE_ENROLLMENT_STATUSES,
    DeviceListResponse,
    DeviceStatus,
    DeviceSummary,
)

RESOURCE_DEVICES = "devices"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
STALE_AFTER_SECONDS = 90 * 24 * 3600  # 90 days


def _epoch(timestamp: str) -> float:
    """Parse an RFC 3339 timestamp to epoch seconds; a null time is oldest."""
    if not timestamp:
        return float("-inf")
    normalized = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
    return datetime.fromisoformat(normalized).timestamp()


class DeviceResourceService:
    """In-memory device resource store. No raw payloads are served."""

    def __init__(self, *, cursor_secret: bytes, stale_after_seconds: int = STALE_AFTER_SECONDS):
        self._cursor_secret = cursor_secret
        self._stale_after = stale_after_seconds
        self._enrollments: dict[str, dict[str, Any]] = {}
        self._observations: dict[str, list[dict[str, Any]]] = {}

    def enroll(self, *, enrollment_id: str, tenant_id: str, device_id: str,
               display_name: str, status: str = "enrolled") -> None:
        """Bind an enrollment. A device UUID already bound to another tenant is refused."""
        for record in self._enrollments.values():
            if record["device_id"] == device_id and record["tenant_id"] != tenant_id:
                raise api_errors.ContractValidationError(
                    "UAD_REQ_DEVICE_UUID_REBOUND",
                    "device UUID is already bound to another tenant.",
                )
        self._enrollments[enrollment_id] = {
            "enrollment_id": enrollment_id,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "display_name": display_name,
            "status": status,
        }

    def delete_enrollment(self, enrollment_id: str) -> None:
        record = self._enrollments.get(enrollment_id)
        if record is not None:
            record["status"] = "deleted"

    def observe(self, *, device_id: str, envelope: dict[str, Any]) -> None:
        self._observations.setdefault(device_id, []).append(envelope)

    def _last_observation(self, device_id: str) -> dict[str, Any] | None:
        records = self._observations.get(device_id, [])
        if not records:
            return None
        return max(records, key=lambda r: (_epoch(r.get("observed_at") or r.get("ingested_at") or ""), r.get("ingested_at") or ""))

    def _status(self, device_id: str, now: int) -> DeviceStatus:
        last = self._last_observation(device_id)
        if last is None or not last.get("observed_at"):
            return DeviceStatus.UNOBSERVED
        if now - _epoch(last["observed_at"]) > self._stale_after:
            return DeviceStatus.OFFLINE
        return DeviceStatus.ONLINE

    def list_devices(
        self,
        tenant_id: str,
        *,
        cursor: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        now: int = 0,
        secret: bytes | None = None,
    ) -> DeviceListResponse:
        """List enrolled devices for one tenant with a tenant-bound cursor."""
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise api_errors.ContractValidationError(
                "UAD_REQ_INVALID_LIMIT", f"limit must be between 1 and {MAX_PAGE_LIMIT}.",
            )
        secret = secret if secret is not None else self._cursor_secret

        position = None
        if cursor is not None:
            position = pagination.decode_cursor(
                cursor, secret, resource=RESOURCE_DEVICES, tenant_id=tenant_id, now=now
            )

        summaries: list[DeviceSummary] = []
        for record in self._enrollments.values():
            if record["tenant_id"] != tenant_id:
                continue  # cross-tenant records are invisible
            if record["status"] not in ACTIVE_ENROLLMENT_STATUSES:
                continue  # deleted/revoked/expired enrollment
            device_id = record["device_id"]
            last = self._last_observation(device_id)
            summaries.append(
                DeviceSummary(
                    device_id=device_id,
                    tenant_id=tenant_id,
                    display_name=record["display_name"],
                    enrollment_id=record["enrollment_id"],
                    status=self._status(device_id, now),
                    last_observation=dict(last) if last else None,
                    last_observed_at=last.get("observed_at") if last else None,
                    last_ingested_at=last.get("ingested_at") if last else None,
                )
            )

        summaries.sort(key=lambda s: s.device_id)

        if position is not None:
            summaries = [s for s in summaries if s.device_id > position.last_key]

        page_items = summaries[:limit]
        next_cursor = None
        if len(summaries) > limit:
            next_cursor = pagination.encode_cursor(
                pagination.CursorPosition(
                    resource=RESOURCE_DEVICES,
                    tenant_id=tenant_id,
                    last_key=page_items[-1].device_id,
                    direction="next",
                    issued_at=now,
                ),
                secret,
            )

        items = [
            {
                "device_id": s.device_id,
                "tenant_id": s.tenant_id,
                "display_name": s.display_name,
                "enrollment_id": s.enrollment_id,
                "status": s.status.value,
                "last_observation": s.last_observation,
                "last_observed_at": s.last_observed_at,
                "last_ingested_at": s.last_ingested_at,
            }
            for s in page_items
        ]
        return DeviceListResponse(
            http_status=200,
            headers={"content-type": "application/json"},
            document={
                "cursor": cursor,
                "next_cursor": next_cursor,
                "items": items,
            },
        )
