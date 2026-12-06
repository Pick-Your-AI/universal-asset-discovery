"""Usage telemetry contract (UAD-E07-WP12-T01, #517).

A separate, minimized event schema for privacy-safe operational signals
only: documented units, fixed time buckets, and one allowed purpose per
category. Collection defaults OFF and is gated by category consent;
revocation stops ingestion. No foreground titles, commands, keystrokes,
or content fields ever pass validation — sensitive keys fail closed.
Events are tenant-scoped, retained for a bounded window, and never reach
shared catalogs.

Standard library only (Python 3.12+). Flat imports: this directory is
hyphenated and is imported flat by its test file.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

#: Category -> documented unit, time bucket (seconds), allowed purpose.
ALLOWLISTED_CATEGORIES: dict[str, dict[str, Any]] = {
    "cpu.percent": {"unit": "percent", "time_bucket_seconds": 300, "purpose": "capacity_planning"},
    "memory.used_bytes": {"unit": "bytes", "time_bucket_seconds": 300, "purpose": "capacity_planning"},
    "network.rx_bytes": {"unit": "bytes", "time_bucket_seconds": 300, "purpose": "capacity_planning"},
    "network.tx_bytes": {"unit": "bytes", "time_bucket_seconds": 300, "purpose": "capacity_planning"},
    "disk.io_bytes": {"unit": "bytes", "time_bucket_seconds": 300, "purpose": "capacity_planning"},
    "power.watts": {"unit": "watts", "time_bucket_seconds": 300, "purpose": "capacity_planning"},
    "compute.duration_seconds": {"unit": "seconds", "time_bucket_seconds": 3600, "purpose": "resource_audit"},
}

SENSITIVE_KEYS = frozenset(
    {
        "app_title",
        "window_title",
        "foreground_title",
        "command",
        "command_line",
        "keystroke",
        "keystrokes",
        "keylog",
        "content",
        "text_content",
        "clipboard",
        "url",
        "username",
        "email",
        "phone",
        "process_args",
        "hostname",
        "serial_number",
        "mac_address",
        "ip_addr",
    }
)

SENSITIVE_SUBSTRINGS = (
    "title",
    "command",
    "keystroke",
    "keylog",
    "content",
    "clipboard",
    "serial",
    "password",
    "token",
)

DEFAULT_RETENTION_DAYS = 30
MAX_SKEW_SECONDS = 600


def find_sensitive_keys(payload: Any) -> list[str]:
    """Recursively detect sensitive/denied fields in any nested payload."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if key in SENSITIVE_KEYS or any(token in lowered for token in SENSITIVE_SUBSTRINGS):
                found.append(key)
            found.extend(find_sensitive_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_sensitive_keys(item))
    return sorted(set(found))


def parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@dataclass(frozen=True)
class TelemetryEvent:
    event_id: str
    tenant_id: str
    device_uuid: str
    category: str
    value: float
    unit: str
    time_bucket: str
    purpose: str
    collected_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "tenant_id": self.tenant_id,
            "device_uuid": self.device_uuid,
            "category": self.category,
            "value": self.value,
            "unit": self.unit,
            "time_bucket": self.time_bucket,
            "purpose": self.purpose,
            "collected_at": self.collected_at,
        }


@dataclass
class ConsentRegistry:
    """Category consent per (tenant, device); defaults OFF."""

    records: dict[tuple[str, str, str], str] = field(default_factory=dict)

    def set(self, tenant_id: str, device_uuid: str, category: str, state: str) -> None:
        self.records[(tenant_id, device_uuid, category)] = state

    def revoke(self, tenant_id: str, device_uuid: str, category: str) -> None:
        self.records[(tenant_id, device_uuid, category)] = "revoked"

    def state_of(self, tenant_id: str, device_uuid: str, category: str) -> str:
        return self.records.get((tenant_id, device_uuid, category), "off")


@dataclass
class UsageTelemetryStore:
    """Minimized, consent-gated, retention-bounded telemetry store."""

    events: list[TelemetryEvent] = field(default_factory=list)
    retention_days: int = DEFAULT_RETENTION_DAYS

    def ingest(
        self,
        payload: Mapping[str, Any],
        consent: ConsentRegistry,
        *,
        now: str,
    ) -> tuple[str, str]:
        """Validate and store one event; sensitive keys fail closed."""
        sensitive = find_sensitive_keys(payload)
        if sensitive:
            return "refused", "denied_sensitive_field"
        for key in ("event_id", "tenant_id", "device_uuid", "category", "value",
                    "unit", "time_bucket", "purpose", "collected_at"):
            if key not in payload or payload[key] in (None, ""):
                return "refused", "missing_required_field"
        category = str(payload["category"])
        spec = ALLOWLISTED_CATEGORIES.get(category)
        if spec is None:
            return "refused", "category_not_allowlisted"
        value = payload["value"]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return "refused", "value_not_numeric"
        if value < 0:
            return "refused", "negative_value"
        if payload["unit"] != spec["unit"]:
            return "refused", "unit_mismatch"
        if payload["purpose"] != spec["purpose"]:
            return "refused", "purpose_mismatch"
        state = consent.state_of(
            str(payload["tenant_id"]), str(payload["device_uuid"]), category
        )
        if state == "off":
            return "refused", "consent_absent"
        if state == "revoked":
            return "refused", "consent_revoked"
        try:
            bucket = parse_utc(str(payload["time_bucket"]))
            collected = parse_utc(str(payload["collected_at"]))
        except ValueError:
            return "refused", "invalid_timestamp"
        if abs((collected - bucket).total_seconds()) > MAX_SKEW_SECONDS:
            return "refused", "skew_exceeded"
        if parse_utc(now) - collected > timedelta(days=self.retention_days):
            return "refused", "retention_expired"
        event = TelemetryEvent(
            event_id=str(payload["event_id"]),
            tenant_id=str(payload["tenant_id"]),
            device_uuid=str(payload["device_uuid"]),
            category=category,
            value=float(value),
            unit=str(payload["unit"]),
            time_bucket=str(payload["time_bucket"]),
            purpose=str(payload["purpose"]),
            collected_at=str(payload["collected_at"]),
        )
        self.events.append(event)
        return "accepted", "ok"

    def aggregate(self, tenant_id: str, device_uuid: str, time_bucket: str) -> dict[str, float]:
        """Per-category sum for one bucket; empty aggregates yield zeros."""
        totals: dict[str, float] = {category: 0.0 for category in ALLOWLISTED_CATEGORIES}
        for event in self.events:
            if event.tenant_id != tenant_id or event.device_uuid != device_uuid:
                continue
            if event.time_bucket != time_bucket:
                continue
            totals[event.category] += event.value
        return totals

    def purge_expired(self, *, now: str) -> int:
        """Drop events older than the retention window; returns count."""
        threshold = parse_utc(now) - timedelta(days=self.retention_days)
        kept = [
            event
            for event in self.events
            if parse_utc(event.collected_at) >= threshold
        ]
        dropped = len(self.events) - len(kept)
        self.events = kept
        return dropped


def check_fixture_metadata(fixture: Mapping[str, Any]) -> None:
    assert fixture.get("collection") == "user_data", "collection must be user_data"
    assert fixture.get("synthetic_only") is True, "fixture must be synthetic-only"
    assert fixture.get("contains_real_pii_or_serials") is False, "fixture must be sanitized"
