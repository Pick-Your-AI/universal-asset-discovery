"""Bounded osquery & Fleet query scheduling simulator (UAD-E09-WP14-T01).

Stdlib only (Python 3.12+). Phase 2 passive inventory scheduling contract
operating strictly after the Phase 1 passive inventory gate. Applies per-pack
interval, deterministic jitter, timeout, concurrency, no-overlap per
(host_id, query_id), on-battery rules, missed-tick coalescing, bounded
service backoff/retry, explicit cancellation, immediate pause on revoked
authorization, and fail-closed oversize output rejection with zero live-query
fallback.

Never executes osquery, never opens sockets, never runs subprocesses, and
never contacts production endpoints. Replays synthetic mock Fleet REST and
recorded osquery evidence only.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

SCHEMA_VERSION = "1.0.0"
FLEET_PIN = "fleet-v4.62.0"
OSQUERY_PIN = "5.14.1"
OSQUERY_SCHEMA_URL = "https://osquery.io/schema/"
FLEET_API_DOC_URL = "https://fleetdm.com/docs/api/rest-api"
OSQUERY_LICENSE_EXPRESSION = "Apache-2.0 OR GPL-2.0-only"
FLEET_LICENSE_EXPRESSION = "MIT AND CC-BY-SA-4.0 (docs) AND Fleet-EE"

_INTEGRATION_DIR = Path(__file__).resolve().parents[1] / "osquery-integration"


def _load_osquery_policy():
    module_name = "uad_wp14_osquery_policy"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(
        module_name, _INTEGRATION_DIR / "osquery_policy.py"
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load osquery_policy.py from {_INTEGRATION_DIR}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


OSQUERY_POLICY = _load_osquery_policy()

KNOWN_OSES = frozenset({"linux", "macos", "windows"})
UNSUPPORTED_MOBILE_OSES = frozenset({"android", "ios", "ipados"})
ALLOWED_SURFACES = frozenset({"osquery-recorded", "fleet-mock-rest"})
ALLOWED_EDITIONS = frozenset({"free", "premium", "n/a"})
ALLOWED_PERMISSIONS = frozenset(
    {"unprivileged", "observer", "observer_plus", "root", "system"}
)
ON_BATTERY_POLICIES = frozenset({"defer", "throttle", "allow"})

MIN_INTERVAL_SECONDS = 300
MAX_INTERVAL_SECONDS = 86400
MIN_SNAPSHOT_INTERVAL_SECONDS = 600
MAX_JITTER_SECONDS = 300
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 600
MAX_CONCURRENT_PER_PACK = 10
MAX_DISPATCH_BUDGET = 100
MAX_RETRIES = 3
MIN_BACKOFF_SECONDS = 1
MAX_BACKOFF_SECONDS = 300
MAX_ROWS = OSQUERY_POLICY.MAX_ROWS
MAX_OUTPUT_BYTES = 65536
MAX_QUERIES_PER_PACK = 10
MAX_HOSTS_PER_CASE = 20

# Dispositions.
ACCEPTED = "accepted"
ACCEPTED_IDLE = "accepted_idle"
PAUSED_REVOKED_AUTHORIZATION = "paused_revoked_authorization"
CANCELLED = "cancelled"
REJECTED_PHASE1_GATE = "rejected_phase1_gate"
PROHIBITED_LIVE_QUERY_FALLBACK = "prohibited_live_query_fallback"
REJECTED_OVERSIZE_OUTPUT = "rejected_oversize_output"
REJECTED_INVALID_SCHEDULE = "rejected_invalid_schedule"
REJECTED_QUERY_SHAPE = "rejected_query_shape"
REJECTED_RESTRICTED_COLUMN = "rejected_restricted_column"
REJECTED_EDITION_GATED = "rejected_edition_gated"
REJECTED_PERMISSION = "rejected_permission"
REJECTED_AUTH = "rejected_auth"
UNSUPPORTED_FOR_OS = "unsupported_for_os"
NOT_YET_VERIFIED = "not_yet_verified"
RETRYABLE_BACKOFF_EXHAUSTED = "retryable_backoff_exhausted"
REJECTED_UNEXPECTED_RESULT = "rejected_unexpected_result"

DISPOSITIONS = frozenset(
    {
        ACCEPTED,
        ACCEPTED_IDLE,
        PAUSED_REVOKED_AUTHORIZATION,
        CANCELLED,
        REJECTED_PHASE1_GATE,
        PROHIBITED_LIVE_QUERY_FALLBACK,
        REJECTED_OVERSIZE_OUTPUT,
        REJECTED_INVALID_SCHEDULE,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        REJECTED_EDITION_GATED,
        REJECTED_PERMISSION,
        REJECTED_AUTH,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        RETRYABLE_BACKOFF_EXHAUSTED,
        REJECTED_UNEXPECTED_RESULT,
    }
)

NON_EMITTING_DISPOSITIONS = frozenset(
    {
        ACCEPTED_IDLE,
        PAUSED_REVOKED_AUTHORIZATION,
        CANCELLED,
        REJECTED_PHASE1_GATE,
        PROHIBITED_LIVE_QUERY_FALLBACK,
        REJECTED_OVERSIZE_OUTPUT,
        REJECTED_INVALID_SCHEDULE,
        REJECTED_QUERY_SHAPE,
        REJECTED_RESTRICTED_COLUMN,
        REJECTED_EDITION_GATED,
        REJECTED_PERMISSION,
        REJECTED_AUTH,
        UNSUPPORTED_FOR_OS,
        NOT_YET_VERIFIED,
        RETRYABLE_BACKOFF_EXHAUSTED,
        REJECTED_UNEXPECTED_RESULT,
    }
)

TAGS = frozenset(
    {
        "allowed",
        "burst",
        "no-overlap",
        "missed-tick",
        "service-backoff",
        "backoff-exhausted",
        "timeout",
        "cancellation",
        "revoked-auth",
        "offline-host",
        "on-battery",
        "oversize-output",
        "no-live-fallback",
        "phase1-gate",
        "edition-gate",
        "os-gate",
        "version-gate",
        "permission-denied",
        "auth-rejected",
        "invalid-schedule",
        "disallowed-sql",
        "malformed",
    }
)
REQUIRED_TAGS = frozenset(
    {
        "allowed",
        "burst",
        "no-overlap",
        "missed-tick",
        "service-backoff",
        "backoff-exhausted",
        "timeout",
        "cancellation",
        "revoked-auth",
        "offline-host",
        "on-battery",
        "oversize-output",
        "no-live-fallback",
        "phase1-gate",
        "edition-gate",
        "os-gate",
        "version-gate",
        "permission-denied",
        "invalid-schedule",
    }
)

BLOCK_REASONS = frozenset(
    {
        "overlap",
        "offline_host",
        "on_battery",
        "service_backoff",
        "concurrency_limit",
        "dispatch_budget",
        "revoked_authorization",
        "cancelled",
        "live_query_fallback_blocked",
    }
)

TIMELINE_ACTIONS = frozenset(
    {
        "set_host_state",
        "revoke_authorization",
        "cancel_pack",
        "cancel_run",
        "attempt_live_query_fallback",
    }
)

_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

TOP_LEVEL_FIELDS = frozenset(
    {"schema_version", "synthetic", "pins", "licenses", "capabilities", "cases"}
)
CASE_REQUIRED_FIELDS = frozenset(
    {
        "id",
        "surface",
        "phase1_gate",
        "authorization",
        "start_time",
        "window_seconds",
        "runtime",
        "pack",
        "hosts",
        "timeline",
        "stall_windows",
        "responses",
        "expected",
        "tags",
    }
)
CASE_OPTIONAL_FIELDS = frozenset({"fleet_endpoint", "notes"})
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "permitted_dispatches",
        "completed_dispatches",
        "failed_dispatches",
        "retry_count",
        "timed_out_count",
        "cancelled_count",
        "overlap_prevented_count",
        "missed_ticks_coalesced",
        "peak_concurrency",
        "paused",
        "live_query_fallback_attempted",
        "rows_emitted",
    }
)


class QuerySchedulingError(ValueError):
    """Raised when the scheduling fixture, policy, or observation contract fails."""


@dataclass
class FakeClock:
    """Deterministic fake monotonic clock anchored at an ISO-8601 UTC instant."""

    start_dt: datetime
    now_seconds: int = 0

    @classmethod
    def from_iso(cls, iso_timestamp: str) -> "FakeClock":
        parsed = _parse_utc_iso(iso_timestamp, "start_time")
        return cls(start_dt=parsed, now_seconds=0)

    def advance(self, delta_seconds: int) -> int:
        if delta_seconds < 0:
            raise QuerySchedulingError("fake clock cannot move backwards")
        self.now_seconds += delta_seconds
        return self.now_seconds

    def set_time(self, target_seconds: int) -> int:
        if target_seconds < self.now_seconds:
            raise QuerySchedulingError("fake clock cannot move backwards")
        self.now_seconds = target_seconds
        return self.now_seconds

    def iso_at(self, offset_seconds: int | None = None) -> str:
        seconds = self.now_seconds if offset_seconds is None else offset_seconds
        dt = self.start_dt + timedelta(seconds=seconds)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class DispatchRecord:
    dispatch_id: str
    host_id: str
    query_id: str
    table: str
    attempt_number: int
    started_at: int
    completed_at: int
    dispatched_iso: str
    completed_iso: str
    output_bytes: int
    rows: tuple[dict[str, Any], ...]


@dataclass
class _InFlightRun:
    dispatch_id: str
    host_id: str
    query_id: str
    table: str
    attempt_number: int
    started_at: int
    timeout_at: int
    finish_at: int | None
    response: dict[str, Any]


@dataclass
class _SlotState:
    host_id: str
    query_id: str
    query_sql: str
    table: str
    next_due_at: int
    tick_index: int = 0
    in_flight: _InFlightRun | None = None
    retry_count: int = 0
    backoff_until: int | None = None
    attempt_count: int = 0
    queued_for_concurrency: bool = False
    queued_at: int | None = None
    queued_is_retry: bool = False


@dataclass(frozen=True)
class ScheduleSimulationResult:
    case_id: str
    surface: str
    pack_id: str
    disposition: str
    permitted_dispatches: int
    completed_dispatches: int
    failed_dispatches: int
    retry_count: int
    timed_out_count: int
    cancelled_count: int
    overlap_prevented_count: int
    missed_ticks_coalesced: int
    peak_concurrency: int
    paused: bool
    live_query_fallback_attempted: bool
    live_query_fallback_blocked_count: int
    rows_emitted: int
    blocked_by_reason: dict[str, int]
    dispatches: tuple[DispatchRecord, ...]
    detail: str


def _fail(where: str, message: str) -> None:
    raise QuerySchedulingError(f"{where}: {message}")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(where, "expected an object")
    return value


def _parse_utc_iso(value: Any, where: str) -> datetime:
    if not isinstance(value, str) or not value:
        _fail(where, "expected non-empty ISO-8601 timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        _fail(where, f"invalid ISO-8601 timestamp {value!r}: {exc}")
    if dt.tzinfo is None:
        _fail(where, f"timestamp {value!r} must include timezone offset")
    return dt.astimezone(timezone.utc)


def deterministic_jitter(
    host_id: str, pack_id: str, query_id: str, tick_index: int, max_jitter_seconds: int
) -> int:
    """Compute bounded deterministic jitter in [0, max_jitter_seconds]."""
    if max_jitter_seconds <= 0:
        return 0
    seed = f"{host_id}|{pack_id}|{query_id}|{tick_index}".encode("utf-8")
    digest = hashlib.sha256(seed).digest()
    return int.from_bytes(digest[:8], "big") % (max_jitter_seconds + 1)


def capabilities() -> dict[str, Any]:
    """Return the versioned capability contract for query scheduling."""
    return {
        "schema_version": SCHEMA_VERSION,
        "phase": 2,
        "requires_phase1_gate": True,
        "requires_scheduled_opt_in": True,
        "read_only": True,
        "allow_live_query_fallback": False,
        "allow_overlap_per_host_query": False,
        "oversize_is_explicit_failure": True,
        "collection_target": "user_data",
        "pins": {
            "fleet": FLEET_PIN,
            "osquery": OSQUERY_PIN,
        },
        "bounds": {
            "min_interval_seconds": MIN_INTERVAL_SECONDS,
            "max_interval_seconds": MAX_INTERVAL_SECONDS,
            "min_snapshot_interval_seconds": MIN_SNAPSHOT_INTERVAL_SECONDS,
            "max_jitter_seconds": MAX_JITTER_SECONDS,
            "min_timeout_seconds": MIN_TIMEOUT_SECONDS,
            "max_timeout_seconds": MAX_TIMEOUT_SECONDS,
            "max_concurrent_per_pack": MAX_CONCURRENT_PER_PACK,
            "max_dispatch_budget": MAX_DISPATCH_BUDGET,
            "max_retries": MAX_RETRIES,
            "max_backoff_seconds": MAX_BACKOFF_SECONDS,
            "max_rows": MAX_ROWS,
            "max_output_bytes": MAX_OUTPUT_BYTES,
        },
        "supported_oses": sorted(KNOWN_OSES),
        "unsupported_oses": sorted(UNSUPPORTED_MOBILE_OSES),
        "on_battery_policies": sorted(ON_BATTERY_POLICIES),
        "allowed_surfaces": sorted(ALLOWED_SURFACES),
    }


def render_capability_table() -> str:
    """Render Markdown capability bounds table for spec sync verification."""
    caps = capabilities()
    bounds = caps["bounds"]
    rows = [
        ("phase", str(caps["phase"])),
        ("requires_phase1_gate", "true"),
        ("requires_scheduled_opt_in", "true"),
        ("allow_live_query_fallback", "false"),
        ("allow_overlap_per_host_query", "false"),
        ("oversize_is_explicit_failure", "true"),
        ("collection_target", caps["collection_target"]),
        ("osquery_pin", OSQUERY_PIN),
        ("fleet_pin", FLEET_PIN),
        ("interval_seconds", f"{bounds['min_interval_seconds']}..{bounds['max_interval_seconds']}"),
        ("snapshot_min_interval_seconds", str(bounds["min_snapshot_interval_seconds"])),
        ("max_jitter_seconds", f"0..min({bounds['max_jitter_seconds']}, interval//4)"),
        ("timeout_seconds", f"{bounds['min_timeout_seconds']}..{bounds['max_timeout_seconds']}"),
        ("max_concurrent_per_pack", f"1..{bounds['max_concurrent_per_pack']}"),
        ("max_dispatch_budget", f"1..{bounds['max_dispatch_budget']}"),
        ("max_retries", f"0..{bounds['max_retries']}"),
        ("max_backoff_seconds", f"1..{bounds['max_backoff_seconds']}"),
        ("max_rows", f"1..{bounds['max_rows']}"),
        ("max_output_bytes", f"1..{bounds['max_output_bytes']}"),
        ("supported_oses", ", ".join(caps["supported_oses"])),
        ("unsupported_oses", ", ".join(caps["unsupported_oses"])),
        ("on_battery_policies", ", ".join(caps["on_battery_policies"])),
    ]
    lines = ["| capability | bound / value |", "|---|---|"]
    for key, val in rows:
        lines.append(f"| `{key}` | `{val}` |")
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render Markdown summary table for all cases in query-scheduling.json."""
    lines = [
        "| case | surface | disposition | permitted | completed | retries | timeouts | cancelled | overlaps | missed | rows |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        exp = case["expected"]
        lines.append(
            f"| `{case['id']}` | `{case['surface']}` | `{exp['disposition']}` | "
            f"{exp['permitted_dispatches']} | {exp['completed_dispatches']} | "
            f"{exp['retry_count']} | {exp['timed_out_count']} | {exp['cancelled_count']} | "
            f"{exp['overlap_prevented_count']} | {exp['missed_ticks_coalesced']} | "
            f"{exp['rows_emitted']} |"
        )
    return "\n".join(lines)


def fixture_digest(path: str | Path) -> str:
    """Return SHA-256 hex digest of the fixture file bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Load and validate query-scheduling.json fail-closed."""
    source = Path(path)
    try:
        raw = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise QuerySchedulingError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise QuerySchedulingError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def _validate_licenses(value: Any) -> None:
    licenses = _mapping(value, "licenses")
    if set(licenses) != {"osquery", "fleet"}:
        _fail("licenses", "must contain exactly osquery and fleet")
    expected = {
        "osquery": OSQUERY_LICENSE_EXPRESSION,
        "fleet": FLEET_LICENSE_EXPRESSION,
    }
    for name, expr in expected.items():
        entry = _mapping(licenses[name], f"licenses.{name}")
        if set(entry) != {"expression", "selected_route", "vendored_upstream_source"}:
            _fail(f"licenses.{name}", "unexpected fields")
        if entry["expression"] != expr:
            _fail(f"licenses.{name}.expression", f"expected {expr!r}")
        if entry["selected_route"] is not None:
            _fail(f"licenses.{name}.selected_route", "must be null")
        if entry["vendored_upstream_source"] is not False:
            _fail(f"licenses.{name}.vendored_upstream_source", "must be false")


def _validate_case_structure(case: Any, index: int) -> str:
    where = f"cases[{index}]"
    obj = _mapping(case, where)
    keys = set(obj)
    missing = CASE_REQUIRED_FIELDS - keys
    unknown = keys - CASE_REQUIRED_FIELDS - CASE_OPTIONAL_FIELDS
    if missing:
        _fail(where, f"missing fields: {sorted(missing)}")
    if unknown:
        _fail(where, f"unknown fields: {sorted(unknown)}")
    cid = obj["id"]
    if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
        _fail(f"{where}.id", "must be kebab-case")
    if obj["surface"] not in ALLOWED_SURFACES:
        _fail(f"{where}.surface", f"must be one of {sorted(ALLOWED_SURFACES)}")
    _parse_utc_iso(obj["start_time"], f"{where}.start_time")
    if not _is_int(obj["window_seconds"]) or obj["window_seconds"] < 0 or obj["window_seconds"] > 86400:
        _fail(f"{where}.window_seconds", "must be integer in 0..86400")
    gate = _mapping(obj["phase1_gate"], f"{where}.phase1_gate")
    if set(gate) != {"passed", "opt_in_scheduled_queries"} or not all(
        isinstance(gate[k], bool) for k in gate
    ):
        _fail(f"{where}.phase1_gate", "must have boolean passed and opt_in_scheduled_queries")
    auth = _mapping(obj["authorization"], f"{where}.authorization")
    if set(auth) != {"initial", "revoke_at"}:
        _fail(f"{where}.authorization", "must have exactly initial and revoke_at")
    if auth["initial"] not in {"authorized", "revoked"}:
        _fail(f"{where}.authorization.initial", "must be authorized or revoked")
    if auth["revoke_at"] is not None and (
        not _is_int(auth["revoke_at"]) or auth["revoke_at"] < 0
    ):
        _fail(f"{where}.authorization.revoke_at", "must be null or integer >= 0")

    runtime = _mapping(obj["runtime"], f"{where}.runtime")
    if set(runtime) != {
        "os",
        "osquery_version",
        "fleet_version",
        "fleet_edition",
        "declared_permission",
    }:
        _fail(f"{where}.runtime", "unexpected or missing runtime fields")

    hosts = obj["hosts"]
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= MAX_HOSTS_PER_CASE:
        _fail(f"{where}.hosts", f"must list 1..{MAX_HOSTS_PER_CASE} hosts")
    seen_hosts: set[str] = set()
    for h_idx, h in enumerate(hosts):
        hm = _mapping(h, f"{where}.hosts[{h_idx}]")
        if set(hm) != {"host_id", "initial_online", "initial_on_battery"}:
            _fail(f"{where}.hosts[{h_idx}]", "unexpected fields")
        hid = hm["host_id"]
        if not isinstance(hid, str) or not _ID_RE.fullmatch(hid) or hid in seen_hosts:
            _fail(f"{where}.hosts[{h_idx}].host_id", "invalid or duplicate host_id")
        seen_hosts.add(hid)
        if not isinstance(hm["initial_online"], bool) or not isinstance(
            hm["initial_on_battery"], bool
        ):
            _fail(f"{where}.hosts[{h_idx}]", "online/on_battery must be boolean")

    if not isinstance(obj["timeline"], list):
        _fail(f"{where}.timeline", "must be a list")
    for e_idx, ev in enumerate(obj["timeline"]):
        em = _mapping(ev, f"{where}.timeline[{e_idx}]")
        if not _is_int(em.get("at")) or em["at"] < 0:
            _fail(f"{where}.timeline[{e_idx}].at", "must be integer >= 0")
        if em.get("action") not in TIMELINE_ACTIONS:
            _fail(f"{where}.timeline[{e_idx}].action", "unknown timeline action")

    if not isinstance(obj["stall_windows"], list):
        _fail(f"{where}.stall_windows", "must be a list")
    prev_to = -1
    for s_idx, sw in enumerate(obj["stall_windows"]):
        sm = _mapping(sw, f"{where}.stall_windows[{s_idx}]")
        if set(sm) != {"from", "to"} or not _is_int(sm["from"]) or not _is_int(sm["to"]):
            _fail(f"{where}.stall_windows[{s_idx}]", "must have integer from and to")
        if sm["from"] < 0 or sm["to"] <= sm["from"] or sm["from"] <= prev_to:
            _fail(f"{where}.stall_windows[{s_idx}]", "must be ordered disjoint intervals")
        prev_to = sm["to"]

    exp = _mapping(obj["expected"], f"{where}.expected")
    if set(exp) != EXPECTED_FIELDS:
        _fail(f"{where}.expected", f"must match {sorted(EXPECTED_FIELDS)}")
    if exp["disposition"] not in DISPOSITIONS:
        _fail(f"{where}.expected.disposition", f"unknown disposition {exp['disposition']!r}")

    tags = obj["tags"]
    if not isinstance(tags, list) or not tags or any(t not in TAGS for t in tags):
        _fail(f"{where}.tags", "must be non-empty list of allowed tags")
    return cid


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate query-scheduling.json structure, pins, licenses, and coverage."""
    doc = _mapping(document, "fixture")
    if set(doc) != TOP_LEVEL_FIELDS:
        _fail("fixture", f"top-level fields must be {sorted(TOP_LEVEL_FIELDS)}")
    if doc["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version", f"expected {SCHEMA_VERSION!r}")
    if doc["synthetic"] is not True:
        _fail("synthetic", "must be true")
    if doc["pins"] != {"fleet": FLEET_PIN, "osquery": OSQUERY_PIN}:
        _fail("pins", "must match pinned versions")
    _validate_licenses(doc["licenses"])
    if doc["capabilities"] != capabilities():
        _fail("capabilities", "must equal e09_wp14_query_scheduling.capabilities()")

    cases = doc["cases"]
    if not isinstance(cases, list) or not cases:
        _fail("cases", "must be a non-empty list")
    seen_ids: set[str] = set()
    all_tags: set[str] = set()
    for idx, case in enumerate(cases):
        cid = _validate_case_structure(case, idx)
        if cid in seen_ids:
            _fail(f"cases[{idx}].id", f"duplicate case id {cid!r}")
        seen_ids.add(cid)
        all_tags.update(case["tags"])

    missing_tags = REQUIRED_TAGS - all_tags
    if missing_tags:
        _fail("cases", f"missing required replay coverage tags: {sorted(missing_tags)}")
    return dict(doc)


def _zero_result(
    case: Mapping[str, Any],
    disposition: str,
    detail: str,
    *,
    paused: bool = False,
    fallback_blocked: int = 0,
    blocked_by_reason: dict[str, int] | None = None,
) -> ScheduleSimulationResult:
    pack_id = str(case.get("pack", {}).get("pack_id", "unknown-pack"))
    return ScheduleSimulationResult(
        case_id=case["id"],
        surface=case["surface"],
        pack_id=pack_id,
        disposition=disposition,
        permitted_dispatches=0,
        completed_dispatches=0,
        failed_dispatches=0,
        retry_count=0,
        timed_out_count=0,
        cancelled_count=0,
        overlap_prevented_count=0,
        missed_ticks_coalesced=0,
        peak_concurrency=0,
        paused=paused,
        live_query_fallback_attempted=False,
        live_query_fallback_blocked_count=fallback_blocked,
        rows_emitted=0,
        blocked_by_reason=blocked_by_reason or {},
        dispatches=(),
        detail=detail,
    )


def _check_fleet_endpoint(endpoint: Any) -> str | None:
    if endpoint is None:
        return None
    if not isinstance(endpoint, Mapping):
        return REJECTED_INVALID_SCHEDULE
    method = str(endpoint.get("method", "")).upper()
    path = str(endpoint.get("path", ""))
    if method != "GET" or "/queries/" in path and path.endswith("/run"):
        return PROHIBITED_LIVE_QUERY_FALLBACK
    allowed_prefixes = (
        "/api/v1/fleet/packs",
        "/api/v1/fleet/hosts/",
        "/api/v1/fleet/teams/",
    )
    if not any(path.startswith(prefix) for prefix in allowed_prefixes):
        return PROHIBITED_LIVE_QUERY_FALLBACK
    return None


def _validate_pack_and_queries(
    case: Mapping[str, Any], os_name: str
) -> tuple[str | None, str, list[tuple[str, str, str]]]:
    pack = case["pack"]
    if not isinstance(pack, Mapping):
        return REJECTED_INVALID_SCHEDULE, "pack must be an object", []
    if pack.get("allow_live_query_fallback") is True:
        return (
            PROHIBITED_LIVE_QUERY_FALLBACK,
            "live query fallback is prohibited on scheduled packs",
            [],
        )
    if pack.get("allow_overlap") is not False:
        return (
            REJECTED_INVALID_SCHEDULE,
            "allow_overlap must be false per host/query",
            [],
        )

    pack_id = pack.get("pack_id")
    if not isinstance(pack_id, str) or not _CASE_ID_RE.fullmatch(pack_id):
        return REJECTED_INVALID_SCHEDULE, "pack_id must be kebab-case", []

    interval = pack.get("interval_seconds")
    snapshot = pack.get("snapshot")
    if not isinstance(snapshot, bool) or not _is_int(interval):
        return REJECTED_INVALID_SCHEDULE, "snapshot and interval_seconds required", []
    if not (MIN_INTERVAL_SECONDS <= interval <= MAX_INTERVAL_SECONDS):
        return (
            REJECTED_INVALID_SCHEDULE,
            f"interval_seconds {interval} outside {MIN_INTERVAL_SECONDS}..{MAX_INTERVAL_SECONDS}",
            [],
        )
    if snapshot and interval < MIN_SNAPSHOT_INTERVAL_SECONDS:
        return (
            REJECTED_INVALID_SCHEDULE,
            f"snapshot interval {interval} below {MIN_SNAPSHOT_INTERVAL_SECONDS}",
            [],
        )

    jitter = pack.get("jitter_seconds")
    max_allowed_jitter = min(MAX_JITTER_SECONDS, interval // 4)
    if not _is_int(jitter) or not (0 <= jitter <= max_allowed_jitter):
        return (
            REJECTED_INVALID_SCHEDULE,
            f"jitter_seconds {jitter} outside 0..{max_allowed_jitter}",
            [],
        )

    timeout = pack.get("timeout_seconds")
    if not _is_int(timeout) or not (MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS):
        return REJECTED_INVALID_SCHEDULE, "timeout_seconds out of bounds", []

    max_conc = pack.get("max_concurrent")
    if not _is_int(max_conc) or not (1 <= max_conc <= MAX_CONCURRENT_PER_PACK):
        return REJECTED_INVALID_SCHEDULE, "max_concurrent out of bounds", []

    max_disp = pack.get("max_dispatches")
    if not _is_int(max_disp) or not (1 <= max_disp <= MAX_DISPATCH_BUDGET):
        return REJECTED_INVALID_SCHEDULE, "max_dispatches out of bounds", []

    max_ret = pack.get("max_retries")
    if not _is_int(max_ret) or not (0 <= max_ret <= MAX_RETRIES):
        return REJECTED_INVALID_SCHEDULE, "max_retries out of bounds", []

    base_bo = pack.get("base_backoff_seconds")
    max_bo = pack.get("max_backoff_seconds")
    if (
        not _is_int(base_bo)
        or not _is_int(max_bo)
        or not (MIN_BACKOFF_SECONDS <= base_bo <= 60)
        or not (base_bo <= max_bo <= MAX_BACKOFF_SECONDS)
    ):
        return REJECTED_INVALID_SCHEDULE, "backoff bounds invalid", []

    battery_policy = pack.get("on_battery_policy")
    mult = pack.get("battery_interval_multiplier")
    if battery_policy not in ON_BATTERY_POLICIES or not _is_int(mult) or not (1 <= mult <= 4):
        return REJECTED_INVALID_SCHEDULE, "on_battery_policy or multiplier invalid", []
    if battery_policy == "throttle" and mult < 2:
        return REJECTED_INVALID_SCHEDULE, "throttle policy requires multiplier >= 2", []

    max_bytes = pack.get("max_output_bytes")
    max_rows = pack.get("max_rows")
    if (
        not _is_int(max_bytes)
        or not (1 <= max_bytes <= MAX_OUTPUT_BYTES)
        or not _is_int(max_rows)
        or not (1 <= max_rows <= MAX_ROWS)
    ):
        return REJECTED_INVALID_SCHEDULE, "output bounds invalid", []

    queries = pack.get("queries")
    if not isinstance(queries, list) or not (1 <= len(queries) <= MAX_QUERIES_PER_PACK):
        return REJECTED_INVALID_SCHEDULE, "queries must list 1..10 queries", []

    validated_queries: list[tuple[str, str, str]] = []
    seen_qids: set[str] = set()
    for q in queries:
        if not isinstance(q, Mapping):
            return REJECTED_INVALID_SCHEDULE, "query entry must be an object", []
        qid = q.get("query_id")
        sql = q.get("query")
        if not isinstance(qid, str) or not _ID_RE.fullmatch(qid) or qid in seen_qids:
            return REJECTED_INVALID_SCHEDULE, "invalid or duplicate query_id", []
        seen_qids.add(qid)
        if not isinstance(sql, str) or not sql.strip():
            return REJECTED_QUERY_SHAPE, "query SQL must be non-empty string", []
        decision = OSQUERY_POLICY.evaluate_query(sql, os_name)
        if decision.disposition == OSQUERY_POLICY.REJECTED_RESTRICTED_COLUMN:
            return REJECTED_RESTRICTED_COLUMN, decision.detail or "restricted column", []
        if decision.disposition == OSQUERY_POLICY.UNSUPPORTED_FOR_OS:
            return UNSUPPORTED_FOR_OS, decision.detail or "unsupported table for os", []
        if decision.disposition == OSQUERY_POLICY.NOT_YET_VERIFIED:
            return NOT_YET_VERIFIED, decision.detail or "unverified os", []
        if decision.disposition != OSQUERY_POLICY.ACCEPTED:
            return REJECTED_QUERY_SHAPE, decision.detail or decision.disposition, []
        assert decision.table is not None
        validated_queries.append((qid, sql, decision.table))

    return None, "ok", validated_queries


def _preflight_case(
    case: Mapping[str, Any],
) -> tuple[str | None, str, list[tuple[str, str, str]]]:
    gate = case["phase1_gate"]
    if gate["passed"] is not True or gate["opt_in_scheduled_queries"] is not True:
        return (
            REJECTED_PHASE1_GATE,
            "Phase 1 passive inventory gate and scheduled query opt-in required",
            [],
        )

    endpoint_err = _check_fleet_endpoint(case.get("fleet_endpoint"))
    if endpoint_err == PROHIBITED_LIVE_QUERY_FALLBACK:
        return (
            PROHIBITED_LIVE_QUERY_FALLBACK,
            "live query fallback or write endpoint is prohibited",
            [],
        )
    if endpoint_err is not None:
        return endpoint_err, "invalid fleet_endpoint", []

    if case["pack"].get("allow_live_query_fallback") is True:
        return (
            PROHIBITED_LIVE_QUERY_FALLBACK,
            "live query fallback is prohibited on scheduled packs",
            [],
        )

    if case["authorization"]["initial"] == "revoked":
        return (
            PAUSED_REVOKED_AUTHORIZATION,
            "authorization revoked prior to schedule start; immediate pause",
            [],
        )

    runtime = case["runtime"]
    os_name = runtime["os"]
    if os_name in UNSUPPORTED_MOBILE_OSES:
        return UNSUPPORTED_FOR_OS, f"mobile OS {os_name!r} has no osquery runtime", []
    if os_name not in KNOWN_OSES:
        return NOT_YET_VERIFIED, f"OS {os_name!r} is not verified at pinned release", []

    if runtime["osquery_version"] != OSQUERY_PIN:
        return (
            NOT_YET_VERIFIED,
            f"osquery version {runtime['osquery_version']!r} != {OSQUERY_PIN!r}",
            [],
        )
    if case["surface"] == "fleet-mock-rest":
        if runtime["fleet_version"] != FLEET_PIN:
            return (
                NOT_YET_VERIFIED,
                f"fleet version {runtime['fleet_version']!r} != {FLEET_PIN!r}",
                [],
            )
        if runtime["fleet_edition"] not in {"free", "premium"}:
            return REJECTED_INVALID_SCHEDULE, "fleet_edition must be free or premium", []
        team_id = case["pack"].get("team_id")
        if team_id is not None and runtime["fleet_edition"] == "free":
            return (
                REJECTED_EDITION_GATED,
                "team-scoped pack schedules require Fleet Premium",
                [],
            )
        if runtime["declared_permission"] not in {"observer", "observer_plus"}:
            return (
                REJECTED_PERMISSION,
                "Fleet read-only scheduling requires observer or observer_plus role",
                [],
            )
    else:
        if runtime["declared_permission"] not in {"unprivileged", "root", "system"}:
            return (
                REJECTED_PERMISSION,
                f"unsupported osquery permission scope {runtime['declared_permission']!r}",
                [],
            )

    err_disp, err_detail, queries = _validate_pack_and_queries(case, os_name)
    if err_disp is not None:
        return err_disp, err_detail, []

    if case["surface"] == "osquery-recorded":
        for _, _, table in queries:
            policy_table = OSQUERY_POLICY.TABLE_POLICIES[table]
            if (
                policy_table.permission != "unprivileged"
                and runtime["declared_permission"] == "unprivileged"
            ):
                return (
                    REJECTED_PERMISSION,
                    f"table {table!r} requires {policy_table.permission!r} permission",
                    [],
                )

    return None, "ok", queries


def _select_response(
    responses: Mapping[str, Any], host_id: str, query_id: str, attempt: int
) -> dict[str, Any]:
    by_host = responses.get("by_host", {})
    if isinstance(by_host, Mapping) and host_id in by_host:
        host_cfg = by_host[host_id]
        if isinstance(host_cfg, Mapping):
            by_attempt = host_cfg.get("by_attempt", {})
            if isinstance(by_attempt, Mapping) and str(attempt) in by_attempt:
                return dict(by_attempt[str(attempt)])
            if "default" in host_cfg and isinstance(host_cfg["default"], Mapping):
                return dict(host_cfg["default"])
            return dict(host_cfg)
    by_attempt = responses.get("by_attempt", {})
    if isinstance(by_attempt, Mapping) and str(attempt) in by_attempt:
        return dict(by_attempt[str(attempt)])
    default_resp = responses.get("default")
    if isinstance(default_resp, Mapping):
        return dict(default_resp)
    return {}


def _project_rows(
    table: str, rows: Any, max_rows: int, max_bytes: int, output_bytes: Any, truncated: Any
) -> tuple[str | None, tuple[dict[str, Any], ...], str]:
    if truncated is True:
        return (
            REJECTED_OVERSIZE_OUTPUT,
            (),
            "upstream marked result truncated; explicit failure required",
        )
    if not _is_int(output_bytes) or output_bytes < 0:
        return REJECTED_UNEXPECTED_RESULT, (), "output_bytes must be non-negative int"
    if output_bytes > max_bytes:
        return (
            REJECTED_OVERSIZE_OUTPUT,
            (),
            f"output_bytes {output_bytes} exceeds max_output_bytes {max_bytes}",
        )
    if not isinstance(rows, list) or any(not isinstance(r, Mapping) for r in rows):
        return REJECTED_UNEXPECTED_RESULT, (), "rows must be a list of objects"
    if len(rows) > max_rows:
        return (
            REJECTED_OVERSIZE_OUTPUT,
            (),
            f"row count {len(rows)} exceeds max_rows {max_rows}",
        )

    table_policy = OSQUERY_POLICY.TABLE_POLICIES[table]
    projected: list[dict[str, Any]] = []
    for row in rows:
        safe_row: dict[str, Any] = {}
        for k, v in row.items():
            if k in table_policy.restricted:
                return (
                    REJECTED_RESTRICTED_COLUMN,
                    (),
                    f"restricted column {k!r} present in recorded output",
                )
            if k in table_policy.columns:
                safe_row[k] = v
        projected.append(safe_row)
    return None, tuple(projected), "ok"


def simulate(case: Mapping[str, Any]) -> ScheduleSimulationResult:
    """Run deterministic fake-clock scheduling simulation for a single fixture case."""
    err_disp, err_detail, validated_queries = _preflight_case(case)
    if err_disp is not None:
        paused = err_disp == PAUSED_REVOKED_AUTHORIZATION
        blocked = {"revoked_authorization": 1} if paused else {}
        return _zero_result(
            case,
            err_disp,
            err_detail,
            paused=paused,
            fallback_blocked=(1 if err_disp == PROHIBITED_LIVE_QUERY_FALLBACK else 0),
            blocked_by_reason=blocked,
        )

    pack = case["pack"]
    pack_id = pack["pack_id"]
    interval = pack["interval_seconds"]
    jitter_max = pack["jitter_seconds"]
    timeout_s = pack["timeout_seconds"]
    max_concurrent = pack["max_concurrent"]
    max_dispatches = pack["max_dispatches"]
    max_retries = pack["max_retries"]
    base_backoff = pack["base_backoff_seconds"]
    max_backoff = pack["max_backoff_seconds"]
    battery_policy = pack["on_battery_policy"]
    battery_mult = pack["battery_interval_multiplier"]
    max_output_bytes = pack["max_output_bytes"]
    max_rows = pack["max_rows"]
    window_seconds = case["window_seconds"]

    clock = FakeClock.from_iso(case["start_time"])
    hosts = {
        h["host_id"]: {
            "online": h["initial_online"],
            "on_battery": h["initial_on_battery"],
        }
        for h in case["hosts"]
    }

    slots: dict[tuple[str, str], _SlotState] = {}
    for hid in sorted(hosts):
        for qid, qsql, table in validated_queries:
            jitter = deterministic_jitter(hid, pack_id, qid, 0, jitter_max)
            slots[(hid, qid)] = _SlotState(
                host_id=hid,
                query_id=qid,
                query_sql=qsql,
                table=table,
                next_due_at=jitter,
            )

    events: list[dict[str, Any]] = [dict(ev) for ev in case["timeline"]]
    if case["authorization"]["revoke_at"] is not None:
        events.append(
            {
                "at": case["authorization"]["revoke_at"],
                "action": "revoke_authorization",
            }
        )
    events.sort(key=lambda e: e["at"])
    event_idx = 0

    stalls = [dict(s) for s in case["stall_windows"]]
    stall_idx = 0

    paused = False
    cancelled = False
    terminal_failure: str | None = None
    terminal_detail: str = ""

    active_runs: list[_InFlightRun] = []
    completed_runs: list[DispatchRecord] = []
    blocked_by_reason: dict[str, int] = {}

    permitted_dispatches = 0
    completed_dispatches = 0
    failed_dispatches = 0
    retry_count = 0
    timed_out_count = 0
    cancelled_count = 0
    overlap_prevented_count = 0
    missed_ticks_coalesced = 0
    peak_concurrency = 0
    live_query_fallback_blocked_count = 0
    budget_checked_slots: set[tuple[str, str]] = set()

    def _inc_block(reason: str, n: int = 1) -> None:
        blocked_by_reason[reason] = blocked_by_reason.get(reason, 0) + n

    def _eff_interval(hid: str) -> int:
        if hosts[hid]["on_battery"] and battery_policy == "throttle":
            return interval * battery_mult
        return interval

    def _cancel_all_active() -> None:
        nonlocal cancelled_count
        for run in active_runs:
            slot = slots[(run.host_id, run.query_id)]
            slot.in_flight = None
            slot.backoff_until = None
            slot.queued_for_concurrency = False
            cancelled_count += 1
        active_runs.clear()

    def _apply_event(ev: Mapping[str, Any]) -> None:
        nonlocal paused, cancelled, cancelled_count, live_query_fallback_blocked_count
        nonlocal terminal_failure, terminal_detail
        action = ev["action"]
        if action == "revoke_authorization":
            paused = True
            _cancel_all_active()
            for slot in slots.values():
                slot.backoff_until = None
                slot.queued_for_concurrency = False
        elif action == "cancel_pack":
            cancelled = True
            _cancel_all_active()
            for slot in slots.values():
                slot.backoff_until = None
                slot.queued_for_concurrency = False
        elif action == "cancel_run":
            hid = ev.get("host_id")
            qid = ev.get("query_id")
            remaining: list[_InFlightRun] = []
            for run in active_runs:
                if (hid is None or run.host_id == hid) and (
                    qid is None or run.query_id == qid
                ):
                    slot = slots[(run.host_id, run.query_id)]
                    slot.in_flight = None
                    slot.backoff_until = None
                    slot.queued_for_concurrency = False
                    cancelled_count += 1
                else:
                    remaining.append(run)
            active_runs[:] = remaining
        elif action == "attempt_live_query_fallback":
            live_query_fallback_blocked_count += 1
            _inc_block("live_query_fallback_blocked")
            terminal_failure = PROHIBITED_LIVE_QUERY_FALLBACK
            terminal_detail = "live query fallback attempt blocked fail-closed"
        elif action == "set_host_state":
            hid = ev.get("host_id")
            if hid in hosts:
                if "online" in ev:
                    hosts[hid]["online"] = bool(ev["online"])
                if "on_battery" in ev:
                    hosts[hid]["on_battery"] = bool(ev["on_battery"])

    def _process_active_at(now: int) -> None:
        nonlocal timed_out_count, failed_dispatches, completed_dispatches, retry_count
        nonlocal terminal_failure, terminal_detail
        still_active: list[_InFlightRun] = []
        for run in active_runs:
            slot = slots[(run.host_id, run.query_id)]
            timed_out = now >= run.timeout_at and (
                run.finish_at is None or run.timeout_at <= run.finish_at
            )
            finished = not timed_out and run.finish_at is not None and now >= run.finish_at
            if not timed_out and not finished:
                still_active.append(run)
                continue

            slot.in_flight = None
            if timed_out:
                timed_out_count += 1
                failed_dispatches += 1
                if slot.retry_count < max_retries and not paused and not cancelled:
                    wait = min(max_backoff, base_backoff * (2**slot.retry_count))
                    slot.retry_count += 1
                    retry_count += 1
                    slot.backoff_until = now + wait
                else:
                    terminal_failure = RETRYABLE_BACKOFF_EXHAUSTED
                    terminal_detail = "dispatch timeout retries exhausted"
                continue

            resp = run.response
            http_status = resp.get("http_status", 200)
            osquery_status = resp.get("osquery_status", 0)

            if http_status == 401:
                failed_dispatches += 1
                terminal_failure = REJECTED_AUTH
                terminal_detail = "Fleet authentication failed (401); no retry"
                continue
            if http_status == 402:
                failed_dispatches += 1
                terminal_failure = REJECTED_EDITION_GATED
                terminal_detail = "Fleet edition gated (402); no retry"
                continue
            if http_status == 403 or osquery_status in (1, "permission_denied"):
                failed_dispatches += 1
                terminal_failure = REJECTED_PERMISSION
                terminal_detail = "permission denied by endpoint/runtime; no retry"
                continue
            if http_status == 429 or (isinstance(http_status, int) and 500 <= http_status <= 599):
                failed_dispatches += 1
                exp_wait = min(max_backoff, base_backoff * (2**slot.retry_count))
                retry_after = resp.get("retry_after")
                if retry_after is not None:
                    if not _is_int(retry_after) or retry_after < 0 or retry_after > max_backoff:
                        terminal_failure = RETRYABLE_BACKOFF_EXHAUSTED
                        terminal_detail = "retry-after invalid or exceeds max_backoff"
                        continue
                    wait = max(exp_wait, retry_after)
                else:
                    wait = exp_wait
                if slot.retry_count < max_retries and not paused and not cancelled:
                    slot.retry_count += 1
                    retry_count += 1
                    slot.backoff_until = now + wait
                else:
                    terminal_failure = RETRYABLE_BACKOFF_EXHAUSTED
                    terminal_detail = f"service backoff retries exhausted (HTTP {http_status})"
                continue
            if http_status != 200 or osquery_status != 0:
                failed_dispatches += 1
                terminal_failure = REJECTED_UNEXPECTED_RESULT
                terminal_detail = "unexpected non-zero response status"
                continue

            proj_err, safe_rows, proj_detail = _project_rows(
                run.table,
                resp.get("rows"),
                max_rows,
                max_output_bytes,
                resp.get("output_bytes"),
                resp.get("truncated", False),
            )
            if proj_err is not None:
                failed_dispatches += 1
                terminal_failure = proj_err
                terminal_detail = proj_detail
                continue

            completed_dispatches += 1
            slot.retry_count = 0
            completed_runs.append(
                DispatchRecord(
                    dispatch_id=run.dispatch_id,
                    host_id=run.host_id,
                    query_id=run.query_id,
                    table=run.table,
                    attempt_number=run.attempt_number,
                    started_at=run.started_at,
                    completed_at=now,
                    dispatched_iso=clock.iso_at(run.started_at),
                    completed_iso=clock.iso_at(now),
                    output_bytes=resp["output_bytes"],
                    rows=safe_rows,
                )
            )
        active_runs[:] = still_active

    def _try_dispatch(slot: _SlotState, now: int, is_retry: bool) -> None:
        nonlocal permitted_dispatches, peak_concurrency, overlap_prevented_count

        if paused:
            _inc_block("revoked_authorization")
            slot.backoff_until = None
            slot.queued_for_concurrency = False
            if not is_retry:
                slot.tick_index += 1
                slot.next_due_at = now + _eff_interval(slot.host_id)
            return

        if cancelled:
            _inc_block("cancelled")
            slot.backoff_until = None
            slot.queued_for_concurrency = False
            if not is_retry:
                slot.tick_index += 1
                slot.next_due_at = now + _eff_interval(slot.host_id)
            return

        if terminal_failure is not None:
            slot.backoff_until = None
            slot.queued_for_concurrency = False
            if not is_retry:
                slot.tick_index += 1
                slot.next_due_at = window_seconds + 1
            return

        if slot.in_flight is not None:
            overlap_prevented_count += 1
            _inc_block("overlap")
            if not is_retry:
                slot.tick_index += 1
                jitter = deterministic_jitter(
                    slot.host_id, pack_id, slot.query_id, slot.tick_index, jitter_max
                )
                slot.next_due_at = now + _eff_interval(slot.host_id) + jitter
            return

        host_state = hosts[slot.host_id]
        if not host_state["online"]:
            _inc_block("offline_host")
            slot.backoff_until = None
            slot.queued_for_concurrency = False
            if not is_retry:
                slot.tick_index += 1
                jitter = deterministic_jitter(
                    slot.host_id, pack_id, slot.query_id, slot.tick_index, jitter_max
                )
                slot.next_due_at = now + _eff_interval(slot.host_id) + jitter
            return

        if host_state["on_battery"] and battery_policy == "defer":
            _inc_block("on_battery")
            slot.backoff_until = None
            slot.queued_for_concurrency = False
            if not is_retry:
                slot.tick_index += 1
                jitter = deterministic_jitter(
                    slot.host_id, pack_id, slot.query_id, slot.tick_index, jitter_max
                )
                slot.next_due_at = now + _eff_interval(slot.host_id) + jitter
            return

        if not is_retry and slot.backoff_until is not None and now < slot.backoff_until:
            _inc_block("service_backoff")
            slot.tick_index += 1
            jitter = deterministic_jitter(
                slot.host_id, pack_id, slot.query_id, slot.tick_index, jitter_max
            )
            slot.next_due_at = now + _eff_interval(slot.host_id) + jitter
            return

        if permitted_dispatches >= max_dispatches:
            key = (slot.host_id, slot.query_id)
            if key not in budget_checked_slots:
                _inc_block("dispatch_budget")
                budget_checked_slots.add(key)
            slot.queued_for_concurrency = False
            slot.backoff_until = None
            if not is_retry:
                slot.tick_index += 1
                slot.next_due_at = window_seconds + 1
            return

        if len(active_runs) >= max_concurrent:
            if not slot.queued_for_concurrency:
                _inc_block("concurrency_limit")
                slot.queued_for_concurrency = True
                slot.queued_at = now
                slot.queued_is_retry = is_retry
            return

        # Permitted synthetic dispatch.
        slot.queued_for_concurrency = False
        slot.queued_at = None
        slot.backoff_until = None
        permitted_dispatches += 1
        slot.attempt_count += 1
        resp = _select_response(
            case["responses"], slot.host_id, slot.query_id, slot.attempt_count
        )
        never_finishes = bool(resp.get("never_finishes", False))
        dur = resp.get("duration_seconds")
        finish_at: int | None = None
        if not never_finishes:
            if not _is_int(dur) or dur < 0:
                finish_at = now + 1
            else:
                finish_at = now + dur

        dispatch_id = f"disp-{permitted_dispatches:04d}"
        run = _InFlightRun(
            dispatch_id=dispatch_id,
            host_id=slot.host_id,
            query_id=slot.query_id,
            table=slot.table,
            attempt_number=slot.attempt_count,
            started_at=now,
            timeout_at=now + timeout_s,
            finish_at=finish_at,
            response=resp,
        )
        slot.in_flight = run
        active_runs.append(run)
        peak_concurrency = max(peak_concurrency, len(active_runs))

        if not is_retry:
            slot.tick_index += 1
            jitter = deterministic_jitter(
                slot.host_id, pack_id, slot.query_id, slot.tick_index, jitter_max
            )
            slot.next_due_at = now + _eff_interval(slot.host_id) + jitter

    while True:
        candidates: list[int] = []
        if event_idx < len(events):
            candidates.append(events[event_idx]["at"])
        if stall_idx < len(stalls):
            candidates.append(stalls[stall_idx]["from"])
        for run in active_runs:
            candidates.append(run.timeout_at)
            if run.finish_at is not None:
                candidates.append(run.finish_at)
        for slot in slots.values():
            if not slot.queued_for_concurrency and slot.next_due_at <= window_seconds:
                candidates.append(slot.next_due_at)
            if slot.backoff_until is not None and slot.backoff_until <= window_seconds:
                candidates.append(slot.backoff_until)

        valid_candidates = [c for c in candidates if c <= window_seconds]
        if not valid_candidates:
            break
        t = min(valid_candidates)

        # Jump over stall windows when the clock stalls at stall.from.
        if stall_idx < len(stalls) and t >= stalls[stall_idx]["from"]:
            stall = stalls[stall_idx]
            stall_idx += 1
            stall_from, stall_to = stall["from"], stall["to"]
            if stall_to > window_seconds:
                break
            clock.set_time(stall_to)
            while event_idx < len(events) and events[event_idx]["at"] <= stall_to:
                _apply_event(events[event_idx])
                event_idx += 1
            _process_active_at(stall_to)
            # Coalesce missed ticks across (stall_from, stall_to).
            for slot in slots.values():
                if paused or cancelled or terminal_failure is not None:
                    continue
                if slot.next_due_at < stall_to and slot.next_due_at >= stall_from:
                    eff = _eff_interval(slot.host_id)
                    missed = 1 + (stall_to - 1 - slot.next_due_at) // eff
                    missed_ticks_coalesced += missed
                    slot.next_due_at = stall_to
            t = stall_to
        else:
            clock.set_time(t)
            while event_idx < len(events) and events[event_idx]["at"] <= t:
                _apply_event(events[event_idx])
                event_idx += 1
            _process_active_at(t)

        # 1) Drain queued-for-concurrency slots first in FIFO + deterministic order.
        queued = [s for s in slots.values() if s.queued_for_concurrency]
        queued.sort(key=lambda s: (s.queued_at or 0, s.host_id, s.query_id))
        for slot in queued:
            _try_dispatch(slot, t, is_retry=slot.queued_is_retry)

        # 2) Fire backoff retries ready at t.
        retries = [
            s
            for s in slots.values()
            if s.backoff_until is not None and s.backoff_until <= t and not s.queued_for_concurrency
        ]
        retries.sort(key=lambda s: (s.host_id, s.query_id))
        for slot in retries:
            _try_dispatch(slot, t, is_retry=True)

        # 3) Fire due ticks at t.
        due = [
            s
            for s in slots.values()
            if s.next_due_at <= t and not s.queued_for_concurrency
        ]
        due.sort(key=lambda s: (s.host_id, s.query_id))
        for slot in due:
            _try_dispatch(slot, t, is_retry=False)

    # Determine final disposition.
    if terminal_failure is not None:
        disposition = terminal_failure
        detail = terminal_detail
    elif paused:
        disposition = PAUSED_REVOKED_AUTHORIZATION
        detail = "authorization revoked; schedule paused immediately with no live fallback"
    elif cancelled:
        disposition = CANCELLED
        detail = "schedule cancelled explicitly"
    elif completed_dispatches > 0:
        disposition = ACCEPTED
        detail = f"completed {completed_dispatches} bounded scheduled dispatch(es)"
    else:
        disposition = ACCEPTED_IDLE
        detail = "zero permitted dispatches completed (offline or on-battery deferral)"

    rows_emitted = (
        0
        if disposition in NON_EMITTING_DISPOSITIONS
        else sum(len(r.rows) for r in completed_runs)
    )
    emitted_dispatches = (
        () if disposition in NON_EMITTING_DISPOSITIONS else tuple(completed_runs)
    )

    return ScheduleSimulationResult(
        case_id=case["id"],
        surface=case["surface"],
        pack_id=pack_id,
        disposition=disposition,
        permitted_dispatches=permitted_dispatches,
        completed_dispatches=completed_dispatches,
        failed_dispatches=failed_dispatches,
        retry_count=retry_count,
        timed_out_count=timed_out_count,
        cancelled_count=cancelled_count,
        overlap_prevented_count=overlap_prevented_count,
        missed_ticks_coalesced=missed_ticks_coalesced,
        peak_concurrency=peak_concurrency,
        paused=paused,
        live_query_fallback_attempted=False,
        live_query_fallback_blocked_count=live_query_fallback_blocked_count,
        rows_emitted=rows_emitted,
        blocked_by_reason=blocked_by_reason,
        dispatches=emitted_dispatches,
        detail=detail,
    )


def replay(fixture: Mapping[str, Any]) -> list[ScheduleSimulationResult]:
    """Replay every case in a validated query-scheduling fixture offline."""
    return [simulate(case) for case in fixture["cases"]]


def _validate_uuid(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise QuerySchedulingError(f"{name} must be a lowercase UUID")
    return value


def build_observations(
    result: ScheduleSimulationResult,
    *,
    source_id: str,
    device_id: str,
    ingested_at: str,
    collector_version: str = "e09-wp14-query-scheduling/1.0.0",
) -> list[dict[str, Any]]:
    """Wrap completed scheduled dispatches into schemas/observations/v1.json envelopes.

    Target is strictly PostgreSQL ``user_data`` (``catalog_id = null``,
    ``match_confidence = null``). Non-emitting or refused dispositions raise
    :class:`QuerySchedulingError` fail-closed.
    """
    _validate_uuid(source_id, "source_id")
    _validate_uuid(device_id, "device_id")
    _parse_utc_iso(ingested_at, "ingested_at")
    if not isinstance(collector_version, str) or not collector_version.strip():
        raise QuerySchedulingError("collector_version must be non-empty")

    if result.disposition in NON_EMITTING_DISPOSITIONS:
        raise QuerySchedulingError(
            f"cannot emit user_data observations for non-emitting disposition {result.disposition!r}"
        )

    envelopes: list[dict[str, Any]] = []
    for rec in result.dispatches:
        obs_seed = f"{result.case_id}:{result.pack_id}:{rec.dispatch_id}:{rec.host_id}"
        obs_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, obs_seed))
        envelopes.append(
            {
                "source_id": source_id,
                "source_record_id": (
                    f"{result.surface}:schedule:{result.pack_id}:"
                    f"{rec.query_id}:{rec.dispatch_id}"
                ),
                "device_id": device_id,
                "observation_id": obs_uuid,
                "observed_at": rec.completed_iso,
                "ingested_at": ingested_at,
                "collector_version": collector_version,
                "schema_version": SCHEMA_VERSION,
                "raw_value": {
                    "pack_id": result.pack_id,
                    "query_id": rec.query_id,
                    "table": rec.table,
                    "host_id": rec.host_id,
                    "dispatched_at": rec.dispatched_iso,
                    "completed_at": rec.completed_iso,
                    "output_bytes": rec.output_bytes,
                    "rows": list(rec.rows),
                },
                "normalized_value": {
                    "collection_target": "user_data",
                    "pack_id": result.pack_id,
                    "query_id": rec.query_id,
                    "table": rec.table,
                    "disposition": result.disposition,
                    "attempt_number": rec.attempt_number,
                    "rows": list(rec.rows),
                },
                "catalog_id": None,
                "match_confidence": None,
                "quality": {
                    "state": "observed",
                    "reasons": ["bounded_scheduled_dispatch"],
                },
            }
        )
    return envelopes
