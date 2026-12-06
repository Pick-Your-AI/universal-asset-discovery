"""Passive Folding@home v8.5 client telemetry (#424).

Parses bounded status/health/connection telemetry from an already-received
Bastet state snapshot. The adapter is receive-only: it validates the snapshot
with the sibling client contract (#384), aggregates allowlisted status fields,
derives explicit healthy/paused/error/offline/unknown dispositions with an
ISO-8601 timestamp, and retains a minimized synthetic raw lineage hash — never
the raw payload.

Privacy: donor/account identity, raw work units, project data, credentials and
network identity are excluded at any depth. A redaction report lists every
forbidden key the parser saw, and those values never reach the emitted record.

Control plane: the module never sends command frames, never opens sockets,
never starts compute and never imports a websocket/HTTP client library.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"
SOURCE = "foldingathome"
CLIENT_FAMILY = "bastet-v8.5"

# Bounded telemetry: at most this many unit records are aggregated; a larger
# snapshot fails closed instead of being truncated silently.
MAX_UNIT_RECORDS = 2048

# Allowlisted unit states after casefolding.
UNIT_STATES = ("running", "ready", "finished", "error", "paused")

DISPOSITIONS = ("healthy", "paused", "error", "offline", "permission_denied", "unknown")

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

# Donor/account identity, raw work units, project data, credentials and
# network identity. Values under these keys never enter the emitted record.
FORBIDDEN_TELEMETRY_KEYS = frozenset({
    "user", "username", "donor", "account", "account_id",
    "team", "cpid", "host_cpid",
    "passkey", "token", "access_token", "api_key", "secret", "password",
    "certificate", "email",
    "project", "project_id", "core", "workunit", "wu", "unit", "assignment",
    "ip_addr", "domain_name", "hostname", "mac_address",
})

FORBIDDEN_KEY_SUBSTRINGS = ("passkey", "token", "cpid", "account", "donor")

# Control-plane libraries the telemetry adapter must never import. socket and
# subprocess are intentionally absent: the pytest harness itself loads them
# into sys.modules, so they cannot serve as import guards here.
CONTROL_PLANE_MODULES = frozenset(
    {"websocket", "websockets", "requests", "aiohttp"}
)


def _validate_snapshot(snapshot: Any) -> dict:
    """Reuse the sibling client contract's fail-closed snapshot check (#384)."""
    client_dir = str(Path(__file__).resolve().parents[1])
    if client_dir not in sys.path:
        sys.path.insert(0, client_dir)
    from client import validate_state_snapshot  # noqa: PLC0415

    return validate_state_snapshot(snapshot)


def find_forbidden_keys(payload: Any) -> list[str]:
    """Every forbidden telemetry key present at any depth, sorted."""
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.lower()
            if key in FORBIDDEN_TELEMETRY_KEYS or any(
                token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS
            ):
                if value is not None:
                    found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


def _unit_state(entry: dict[str, Any]) -> str | None:
    raw = entry.get("state")
    if isinstance(raw, str):
        lowered = raw.strip().lower()
        if lowered in UNIT_STATES:
            return lowered
    return None


def _aggregate_units(units: Any) -> dict[str, int] | None:
    """Aggregate allowlisted unit-state counts; None when out of bounds."""
    if not isinstance(units, list):
        return None
    if len(units) > MAX_UNIT_RECORDS:
        return None
    counts = {state: 0 for state in UNIT_STATES}
    for entry in units:
        if not isinstance(entry, dict):
            continue
        state = _unit_state(entry)
        if state is not None:
            counts[state] += 1
    return counts


def _disposition(info: dict[str, Any], counts: dict[str, int]) -> str:
    state = info.get("state")
    if state == "permission_denied":
        return "permission_denied"
    if "connected" not in info:
        return "unknown"
    if info.get("connected") is not True:
        return "offline"
    if counts.get("error", 0) > 0:
        return "error"
    if info.get("paused") is True:
        return "paused"
    if sum(counts.values()) > 0:
        return "healthy"
    return "healthy"


def _lineage_digest(record: dict[str, Any]) -> str:
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def parse_telemetry(snapshot: Any, observed_at: Any) -> dict[str, Any]:
    """Parse one snapshot into minimal safe telemetry with a disposition."""
    if isinstance(snapshot, dict) and "cmd" in snapshot:
        return {"disposition": "refused", "reason": "control_plane_frame"}
    if not _is_iso_utc(observed_at):
        return {"disposition": "refused", "reason": "missing_timestamp"}
    try:
        _validate_snapshot(snapshot)
    except Exception as error:
        return {"disposition": "refused", "reason": "malformed_snapshot", "detail": str(error)}
    redacted_keys = find_forbidden_keys(snapshot)
    info = snapshot["info"]
    counts = _aggregate_units(snapshot.get("units", []))
    if counts is None:
        return {"disposition": "refused", "reason": "unbounded_telemetry"}
    status = _disposition(info, counts)
    record = {
        "contract_version": CONTRACT_VERSION_STR,
        "source": SOURCE,
        "client_family": CLIENT_FAMILY,
        "collection": "user_data",
        "status": status,
        "connected": info.get("connected"),
        "paused": info.get("paused"),
        "cpus": info.get("cpus") if isinstance(info.get("cpus"), int) else None,
        "units_total": sum(counts.values()),
        "units_running": counts["running"],
        "units_ready": counts["ready"],
        "units_finished": counts["finished"],
        "units_error": counts["error"],
        "units_paused": counts["paused"],
        "observed_at": observed_at,
    }
    record["lineage_digest"] = _lineage_digest(record)
    return {
        "disposition": "accepted",
        "reason": "ok",
        "record": record,
        "redacted_keys": redacted_keys,
    }


def redact_telemetry(snapshot: Any) -> dict[str, Any]:
    """Redaction entry point: report every forbidden key without emitting it."""
    if isinstance(snapshot, dict) and "cmd" in snapshot:
        return {"disposition": "refused", "reason": "control_plane_frame"}
    redacted_keys = find_forbidden_keys(snapshot)
    try:
        _validate_snapshot(snapshot)
    except Exception:
        return {
            "disposition": "refused",
            "reason": "malformed_snapshot",
            "redacted_keys": redacted_keys,
        }
    return {"disposition": "accepted", "reason": "ok", "redacted_keys": redacted_keys}


def verify_lineage(record: dict[str, Any] | None) -> dict[str, Any]:
    """Recompute the lineage digest over the minimized record fields."""
    if not isinstance(record, dict):
        return {"disposition": "refused", "reason": "invalid_record_shape"}
    digest = record.get("lineage_digest")
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        return {"disposition": "refused", "reason": "missing_lineage_digest"}
    minimized = {key: value for key, value in record.items() if key != "lineage_digest"}
    if _lineage_digest(minimized) != digest:
        return {"disposition": "refused", "reason": "lineage_mismatch"}
    return {"disposition": "accepted", "reason": "ok"}


def assert_no_control_plane_imports() -> None:
    """Fail the test if any control-plane library was imported."""
    loaded = CONTROL_PLANE_MODULES & set(sys.modules)
    if loaded:
        raise AssertionError(f"control-plane modules imported: {sorted(loaded)}")


def apply(operation: dict[str, Any]) -> dict[str, Any]:
    """Dispatch one telemetry fixture operation."""
    op_type = operation.get("operation")
    if op_type == "parse_telemetry":
        return parse_telemetry(operation.get("snapshot"), operation.get("observed_at"))
    if op_type == "redact_telemetry":
        return redact_telemetry(operation.get("snapshot"))
    if op_type == "verify_lineage":
        return verify_lineage(operation.get("record"))
    return {"disposition": "refused", "reason": "unknown_operation"}
