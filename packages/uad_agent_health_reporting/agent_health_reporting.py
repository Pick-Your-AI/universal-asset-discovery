"""Agent health reporting contract (UAD-E03-WP15-T01, issue #342).

Standard library only, Python 3.12+. Builds a minimized local health report from a raw
collector status snapshot. Only allowlisted fields leave the function: collector running,
last success, backlog and error counts by a fixed taxonomy. Free text (error messages),
user, host, device and source payload fields are never copied, whatever the input holds.

Rules (fail closed):
  * Collector ids must be in the configured registry. An unregistered id may carry a host or
    user name, so the collector is dropped and only counted (``unregistered_collectors``).
  * Error codes outside the taxonomy are counted as ``unclassified``; messages are dropped.
  * "No permission" and "no assets" are different outcomes: a collector denied access reports
    ``no_permission`` with ``asset_count = None``, never zero.
  * Timestamps need an offset and are reported in UTC; a backlog or asset count must be a
    non-negative integer; a lifecycle state must be one of #296's states. Anything else
    raises ``HealthReportError`` and no report is produced.
  * Thresholds (stale age, backlog limit) are configuration; none are built in.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from uad_lifecycle import LifecycleState

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

ERROR_TAXONOMY = (
    "permission_denied", "source_unavailable", "timeout", "parse_error",
    "transport_failure", "buffer_full", "consent_missing", "internal", "unclassified",
)
OUTCOMES = ("assets_found", "no_assets", "no_permission", "not_run")
RUNNING_STATES = (LifecycleState.READY.value, LifecycleState.DRAINING.value)
DEGRADED_REASONS = (
    "collector_not_running", "never_succeeded", "stale_success", "backlog_high",
    "permission_denied", "transport_failing", "unregistered_collector",
)
MODES = ("healthy", "degraded", "unavailable")
COLLECTOR_FIELDS = ("collector_id", "lifecycle_state", "running", "last_success_at", "outcome",
                    "asset_count", "backlog", "oldest_backlog_age_seconds", "errors", "degraded_reasons")
REPORT_FIELDS = ("contract_version", "agent_version", "generated_at", "mode", "degraded_reasons",
                 "collectors", "unregistered_collectors")


class HealthReportError(ValueError):
    """Invalid input: no report is produced."""


def _utc(value, field):
    if value is None:
        return None
    if not isinstance(value, str):
        raise HealthReportError(f"{field} must be an ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise HealthReportError(f"{field} is not ISO 8601") from error
    if parsed.tzinfo is None:
        raise HealthReportError(f"{field} has no UTC offset")
    return parsed.astimezone(timezone.utc)


def _iso(value):
    return None if value is None else value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _count(value, field, allow_none=False):
    if value is None and allow_none:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise HealthReportError(f"{field} must be a non-negative integer")
    return value


def _outcome(raw, errors):
    if errors.get("permission_denied"):
        return "no_permission", None
    if raw.get("last_run_completed_at") is None:
        return "not_run", None
    count = _count(raw.get("asset_count"), "asset_count")
    return ("assets_found" if count else "no_assets"), count


def _collector(raw, now, config):
    state = raw.get("lifecycle_state")
    if state not in {s.value for s in LifecycleState}:
        raise HealthReportError("lifecycle_state is not a #296 lifecycle state")
    errors = {}
    for event in raw.get("errors", []):
        code = event.get("code") if isinstance(event, dict) else None
        code = code if code in ERROR_TAXONOMY else "unclassified"
        errors[code] = errors.get(code, 0) + 1
    _utc(raw.get("last_run_completed_at"), "last_run_completed_at")
    last_success = _utc(raw.get("last_success_at"), "last_success_at")
    backlog = _count(raw.get("backlog", 0), "backlog")
    oldest = _count(raw.get("oldest_backlog_age_seconds"), "oldest_backlog_age_seconds", allow_none=True)
    outcome, asset_count = _outcome(raw, errors)
    running = state in RUNNING_STATES
    reasons = []
    if not running:
        reasons.append("collector_not_running")
    if last_success is None:
        reasons.append("never_succeeded")
    elif (now - last_success).total_seconds() > config["stale_after_seconds"]:
        reasons.append("stale_success")
    if backlog > config["backlog_high"]:
        reasons.append("backlog_high")
    if outcome == "no_permission":
        reasons.append("permission_denied")
    if errors.get("transport_failure"):
        reasons.append("transport_failing")
    return {"collector_id": raw["collector_id"], "lifecycle_state": state, "running": running,
            "last_success_at": _iso(last_success), "outcome": outcome, "asset_count": asset_count,
            "backlog": backlog, "oldest_backlog_age_seconds": oldest,
            "errors": dict(sorted(errors.items())), "degraded_reasons": reasons}


def build_health_report(raw: dict, config: dict) -> dict:
    """Return the minimized, redacted health report for one raw local status snapshot."""
    now = _utc(raw.get("now"), "now")
    if now is None:
        raise HealthReportError("now is required")
    registered = set(config["registered_collectors"])
    collectors, unregistered = [], 0
    for entry in raw.get("collectors", []):
        if not isinstance(entry, dict) or entry.get("collector_id") not in registered:
            unregistered += 1
            continue
        collectors.append(_collector(entry, now, config))
    collectors.sort(key=lambda c: c["collector_id"])
    reasons = sorted({r for c in collectors for r in c["degraded_reasons"]} | ({"unregistered_collector"} if unregistered else set()),
                     key=DEGRADED_REASONS.index)
    if not any(c["running"] for c in collectors):
        mode = "unavailable"
    else:
        mode = "degraded" if reasons else "healthy"
    agent_version = raw.get("agent_version")
    if not isinstance(agent_version, str) or not all(p.isdigit() for p in agent_version.split(".")) or agent_version.count(".") != 2:
        raise HealthReportError("agent_version must be MAJOR.MINOR.PATCH")
    return {"contract_version": CONTRACT_VERSION_STR, "agent_version": agent_version, "generated_at": _iso(now),
            "mode": mode, "degraded_reasons": reasons, "collectors": collectors, "unregistered_collectors": unregistered}


def export_status(report: dict) -> str:
    """Canonical JSON export of a report; refuses any key outside the allowlist."""
    if set(report) != set(REPORT_FIELDS) or any(set(c) != set(COLLECTOR_FIELDS) for c in report["collectors"]):
        raise HealthReportError("report holds fields outside the allowlist")
    return json.dumps(report, sort_keys=True, separators=(",", ":"))


def sentinels_found(export: str, sentinels) -> list[str]:
    """Return every seeded sentinel that appears in an export (an empty list means redacted)."""
    return [s for s in sentinels if s in export]
