"""API contract version compatibility rules (#976).

Standard library only (Python 3.12+). Flat module (no ``__init__.py``) so a
full-repo pytest run never collides on a bare ``compat`` module name.

- A client negotiates a known contract version; an unknown version fails
  clearly, and a sunset (breaking) version returns an explicit migration.
- Additive fields introduced by a newer version are ignored by older clients
  (backward-compatible), while an enum extension (a new enum value) is reported
  as an explicit incompatibility for older clients.
"""

from __future__ import annotations

from typing import Any

CONTRACT_VERSION = "1.0.0"

CONTRACT_VERSIONS = {
    "1.0.0": {
        "fields": {"device_id", "device_name"},
        "enums": {"status": frozenset({"active", "stale"})},
    },
    "1.1.0": {
        "fields": {"device_id", "device_name", "device_label"},  # additive
        "enums": {"status": frozenset({"active", "stale", "deleted"})},  # extension
    },
}

SUNSET_VERSIONS = frozenset({"0.9.0"})
LATEST_VERSION = "1.1.0"

#: Explicit migrations for sunset versions (old field -> new field).
MIGRATIONS = {
    "0.9.0": {"to": "1.0.0", "field_map": {"name": "device_name"}},
}


def negotiate(client_version: str) -> dict[str, Any]:
    """Negotiate a known contract version; unknown/sunset get explicit outcomes."""
    if client_version in CONTRACT_VERSIONS:
        return {"status": "ok", "negotiated_version": client_version}
    if client_version in SUNSET_VERSIONS:
        return {
            "status": "sunset",
            "negotiated_version": None,
            "migration": {
                "from": client_version,
                "to": MIGRATIONS[client_version]["to"],
                "field_map": dict(MIGRATIONS[client_version]["field_map"]),
            },
        }
    return {
        "status": "unknown",
        "negotiated_version": None,
        "error": "unknown_version",
    }


def validate_payload(payload: dict, client_version: str) -> dict[str, Any]:
    """Check a payload against a client version's field/enum grammar."""
    if client_version not in CONTRACT_VERSIONS:
        return {"status": "incompatible", "reason": "unknown_version"}
    spec = CONTRACT_VERSIONS[client_version]

    ignored_additive = sorted(key for key in payload if key not in spec["fields"])

    for field, allowed in spec["enums"].items():
        if field in payload and payload[field] not in allowed:
            return {
                "status": "incompatible",
                "reason": "unknown_enum",
                "field": field,
                "value": payload[field],
            }

    return {"status": "ok", "ignored_additive_fields": ignored_additive}


def migrate_payload(payload: dict, from_version: str) -> dict[str, Any]:
    """Apply the explicit migration for a sunset version."""
    migration = MIGRATIONS.get(from_version)
    if migration is None:
        return {"status": "incompatible", "reason": "no_migration_defined"}
    migrated = {
        migration["field_map"].get(key, key): value for key, value in payload.items()
    }
    return {
        "status": "ok",
        "migrated_to": migration["to"],
        "payload": migrated,
    }
