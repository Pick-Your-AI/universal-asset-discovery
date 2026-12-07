#!/usr/bin/env python3
"""Independent startup, liveness, and readiness probe evaluator and local HTTP server.

Implements UAD-E17-WP16-T01 (#1293) / ops/health/probe-contract.md:
- /startupz: process bootstrap & passive-mode latch only.
- /healthz: process responsiveness only (never queries DB, schema, or optional adapters).
- /readyz: DB connectivity + 3-collection schema compatibility (user_data,
  hardware_catalog, software_catalog) + drain gate; optional source adapters
  stay separate as a non-gating category.
- /health/optional-sources: non-gating optional passive adapter status.

Python 3.12+ standard library only; 100% offline; synthetic fixtures only.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import sys
import threading
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONTRACT_DOC_PATH = REPO_ROOT / "ops" / "health" / "probe-contract.md"
DEFAULT_FIXTURE_PATH = REPO_ROOT / "ops" / "health" / "e17-wp16-probe-contract-fixtures.json"

CONTRACT_VERSION = "1.0.0"
THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)

STARTUP_STATUSES: frozenset[str] = frozenset({"started", "starting", "disabled", "failed"})
STARTUP_ERRORS: frozenset[str] = frozenset(
    {"none", "startup_in_progress", "startup_config_invalid", "probe_disabled"}
)

LIVENESS_STATUSES: frozenset[str] = frozenset({"ok", "unhealthy"})
LIVENESS_ERRORS: frozenset[str] = frozenset(
    {"none", "process_unresponsive", "process_panicked", "probe_disabled"}
)

READINESS_STATUSES: frozenset[str] = frozenset({"ready", "not_ready"})
READINESS_ERRORS: frozenset[str] = frozenset(
    {
        "none",
        "startup_in_progress",
        "startup_config_invalid",
        "instance_draining",
        "database_unavailable",
        "database_timeout",
        "missing_required_schema",
        "schema_incompatible",
        "pending_migrations",
        "ledger_checksum_mismatch",
        "schema_isolation_violation",
        "probe_disabled",
    }
)

OPTIONAL_SOURCE_CATEGORIES: frozenset[str] = frozenset(
    {
        "healthy",
        "degraded_missing_adapter",
        "degraded_unavailable",
        "disabled",
        "not_evaluated",
    }
)

OPTIONAL_ENDPOINT_STATUSES: frozenset[str] = frozenset({"healthy", "degraded", "disabled"})
OPTIONAL_ENDPOINT_ERRORS: frozenset[str] = frozenset(
    {
        "none",
        "optional_adapter_missing",
        "optional_source_unavailable",
        "optional_sources_disabled",
    }
)

UNKNOWN_STATUSES: frozenset[str] = frozenset({"not_found", "method_not_allowed"})
UNKNOWN_ERRORS: frozenset[str] = frozenset({"unsupported_route", "method_not_allowed"})

PROBE_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "startup": frozenset({"probe", "status", "error_category"}),
    "liveness": frozenset({"probe", "status", "error_category"}),
    "readiness": frozenset({"probe", "status", "error_category", "optional_sources"}),
    "optional_sources": frozenset({"probe", "status", "error_category"}),
    "unknown": frozenset({"probe", "status", "error_category"}),
}

PROBE_DEFAULT_TIMINGS: dict[str, dict[str, int]] = {
    "startup": {
        "timeout_ms": 2000,
        "check_deadline_ms": 1500,
        "period_seconds": 5,
        "failure_threshold": 12,
        "success_threshold": 1,
    },
    "liveness": {
        "timeout_ms": 1000,
        "check_deadline_ms": 500,
        "period_seconds": 10,
        "failure_threshold": 3,
        "success_threshold": 1,
    },
    "readiness": {
        "timeout_ms": 2000,
        "check_deadline_ms": 1500,
        "period_seconds": 5,
        "failure_threshold": 3,
        "success_threshold": 1,
    },
    "optional_sources": {
        "timeout_ms": 1000,
        "check_deadline_ms": 500,
        "period_seconds": 15,
        "failure_threshold": 3,
        "success_threshold": 1,
    },
}

FORBIDDEN_INTERNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "credential_assignment",
        re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|dsn)\b\s*[:=]"),
    ),
    ("uuid", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("file_path", re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")),
    (
        "sql_or_schema_leak",
        re.compile(
            r"(?i)(?:\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\buser_data\b|"
            r"\bhardware_catalog\b|\bsoftware_catalog\b|\bpostgresql://|\bpsycopg\b|\bsocket\b|\btraceback\b)"
        ),
    ),
)


class ProbeContractError(ValueError):
    """Raised when a probe contract definition or probe response violates invariants."""


@dataclass(frozen=True)
class OptionalAdapterState:
    """Sanitized status for one optional passive discovery adapter."""

    adapter_name: str
    enabled: bool = True
    installed: bool = True
    reachable: bool = True
    passive_only: bool = True
    compute_execution_requested: bool = False


@dataclass(frozen=True)
class DatabaseProbeSnapshot:
    """Observed PostgreSQL connectivity and three-collections schema compatibility."""

    reachable: bool = True
    timed_out: bool = False
    present_schemas: tuple[str, ...] = THREE_COLLECTIONS
    schema_revision: str | None = "0002"
    allowed_revisions: tuple[str, ...] = ("0002",)
    pending_migrations: tuple[str, ...] = ()
    ledger_checksum_valid: bool = True
    unit_records_isolated_to_user_data: bool = True


@dataclass(frozen=True)
class ServiceProbeState:
    """Complete synthetic service state evaluated independently by each probe."""

    startup_completed: bool = True
    startup_failed: bool = False
    startup_probe_enabled: bool = True
    liveness_probe_enabled: bool = True
    readiness_probe_enabled: bool = True
    process_alive: bool = True
    event_loop_responsive: bool = True
    process_panicked: bool = False
    draining: bool = False
    passive_discovery_only: bool = True
    compute_opt_in_granted: bool = False
    db_state: DatabaseProbeSnapshot = field(default_factory=DatabaseProbeSnapshot)
    db_checker: Callable[[], DatabaseProbeSnapshot] | None = None
    optional_adapters: tuple[OptionalAdapterState, ...] = (
        OptionalAdapterState(adapter_name="boinc_passive"),
        OptionalAdapterState(adapter_name="fah_passive"),
    )


@dataclass(frozen=True)
class ProbeDecision:
    """Result of evaluating one probe endpoint."""

    http_status: int
    body: dict[str, str]


# ---------------------------------------------------------------------------
# Contract & response validation
# ---------------------------------------------------------------------------


def validate_probe_contract(contract: Mapping[str, Any]) -> list[str]:
    """Return a list of invariant violations for a probe contract mapping."""
    issues: list[str] = []

    if contract.get("contract_version") != CONTRACT_VERSION:
        issues.append(f"contract_version must be {CONTRACT_VERSION!r}")
    if contract.get("synthetic_only") is not True:
        issues.append("synthetic_only must be true")
    if contract.get("operational_approval_granted") is not False:
        issues.append("operational_approval_granted must be false")

    arch = contract.get("architectural_invariants")
    if not isinstance(arch, Mapping):
        issues.append("architectural_invariants must be a mapping")
    else:
        if tuple(arch.get("three_collections") or ()) != THREE_COLLECTIONS:
            issues.append(f"three_collections must equal {list(THREE_COLLECTIONS)}")
        if arch.get("unit_records_confined_to") != "user_data":
            issues.append("unit_records_confined_to must be 'user_data'")
        if arch.get("preserve_source_payload_lineage") is not True:
            issues.append("preserve_source_payload_lineage must be true")
        if arch.get("keep_unverified_fields_explicit") is not True:
            issues.append("keep_unverified_fields_explicit must be true")
        if arch.get("passive_discovery_only") is not True:
            issues.append("passive_discovery_only must be true")
        if arch.get("compute_opt_in_required") is not True:
            issues.append("compute_opt_in_required must be true")
        if arch.get("compute_execution_enabled") is not False:
            issues.append("compute_execution_enabled must be false")

    probes = contract.get("probes")
    if not isinstance(probes, Mapping):
        issues.append("probes must be a mapping")
        return issues

    for required_probe in ("startup", "liveness", "readiness", "optional_sources"):
        if not isinstance(probes.get(required_probe), Mapping):
            issues.append(f"probes.{required_probe} must be a mapping")

    liveness = probes.get("liveness")
    if isinstance(liveness, Mapping):
        if liveness.get("path") != "/healthz":
            issues.append("probes.liveness.path must be '/healthz'")
        if liveness.get("checks_database") is not False:
            issues.append("liveness must not check the database (checks_database=false)")
        if liveness.get("checks_schema") is not False:
            issues.append("liveness must not check schema (checks_schema=false)")
        if liveness.get("checks_optional_sources") is not False:
            issues.append("liveness must not check optional sources (checks_optional_sources=false)")

    startup = probes.get("startup")
    if isinstance(startup, Mapping):
        if startup.get("path") != "/startupz":
            issues.append("probes.startup.path must be '/startupz'")
        if startup.get("latches_once_started") is not True:
            issues.append("startup probe must latch once started")
        if startup.get("checks_optional_sources") is not False:
            issues.append("startup probe must not gate on optional sources")

    readiness = probes.get("readiness")
    if isinstance(readiness, Mapping):
        if readiness.get("path") != "/readyz":
            issues.append("probes.readiness.path must be '/readyz'")
        if readiness.get("checks_database") is not True:
            issues.append("readiness must verify database connectivity")
        if readiness.get("checks_schema") is not True:
            issues.append("readiness must verify required schemas")
        if readiness.get("gates_on_optional_sources") is not False:
            issues.append("readiness must not gate on optional sources")
        if tuple(readiness.get("required_schemas") or ()) != THREE_COLLECTIONS:
            issues.append(f"readiness.required_schemas must equal {list(THREE_COLLECTIONS)}")

    for probe_name, defaults in PROBE_DEFAULT_TIMINGS.items():
        cfg = probes.get(probe_name)
        if not isinstance(cfg, Mapping):
            continue
        timeout_ms = cfg.get("timeout_ms")
        deadline_ms = cfg.get("check_deadline_ms")
        if not isinstance(timeout_ms, int) or timeout_ms <= 0:
            issues.append(f"probes.{probe_name}.timeout_ms must be positive int")
        if not isinstance(deadline_ms, int) or deadline_ms <= 0:
            issues.append(f"probes.{probe_name}.check_deadline_ms must be positive int")
        if isinstance(timeout_ms, int) and isinstance(deadline_ms, int) and deadline_ms > timeout_ms:
            issues.append(f"probes.{probe_name}.check_deadline_ms must be <= timeout_ms")
        for key in ("period_seconds", "failure_threshold", "success_threshold"):
            val = cfg.get(key)
            if not isinstance(val, int) or val <= 0:
                issues.append(f"probes.{probe_name}.{key} must be positive int")
        if probe_name == "liveness" and isinstance(timeout_ms, int) and timeout_ms > defaults["timeout_ms"]:
            issues.append("liveness timeout_ms exceeds bounded ceiling (1000ms)")

    return issues


def validate_probe_response(probe_name: str, http_status: int, body: Mapping[str, Any]) -> list[str]:
    """Validate that a probe HTTP response contains only closed-set status/error categories."""
    issues: list[str] = []
    if probe_name not in PROBE_ALLOWED_KEYS:
        return [f"unknown probe name: {probe_name!r}"]

    expected_keys = PROBE_ALLOWED_KEYS[probe_name]
    if set(body.keys()) != expected_keys:
        issues.append(
            f"response keys {sorted(body.keys())} do not match closed set {sorted(expected_keys)}"
        )

    if body.get("probe") != probe_name:
        issues.append(f"response probe {body.get('probe')!r} != {probe_name!r}")

    for key, val in body.items():
        if not isinstance(val, str) or not val:
            issues.append(f"field {key!r} must be a non-empty string category")
            continue
        for label, pattern in FORBIDDEN_INTERNAL_PATTERNS:
            if pattern.search(val):
                issues.append(f"field {key!r} leaked forbidden internal pattern ({label})")

    status = body.get("status")
    err = body.get("error_category")

    if probe_name == "startup":
        if status not in STARTUP_STATUSES:
            issues.append(f"invalid startup status: {status!r}")
        if err not in STARTUP_ERRORS:
            issues.append(f"invalid startup error_category: {err!r}")
        if status == "started" and (http_status != 200 or err != "none"):
            issues.append("started startup probe must return 200 with error_category='none'")
        if status in {"starting", "disabled", "failed"} and (http_status != 503 or err == "none"):
            issues.append("non-started startup probe must return 503 with non-none error_category")

    elif probe_name == "liveness":
        if status not in LIVENESS_STATUSES:
            issues.append(f"invalid liveness status: {status!r}")
        if err not in LIVENESS_ERRORS:
            issues.append(f"invalid liveness error_category: {err!r}")
        if status == "ok" and (http_status != 200 or err != "none"):
            issues.append("ok liveness probe must return 200 with error_category='none'")
        if status == "unhealthy" and (http_status != 503 or err == "none"):
            issues.append("unhealthy liveness probe must return 503 with non-none error_category")

    elif probe_name == "readiness":
        opt = body.get("optional_sources")
        if status not in READINESS_STATUSES:
            issues.append(f"invalid readiness status: {status!r}")
        if err not in READINESS_ERRORS:
            issues.append(f"invalid readiness error_category: {err!r}")
        if opt not in OPTIONAL_SOURCE_CATEGORIES:
            issues.append(f"invalid optional_sources category: {opt!r}")
        if status == "ready" and (http_status != 200 or err != "none"):
            issues.append("ready readiness probe must return 200 with error_category='none'")
        if status == "not_ready" and (http_status != 503 or err == "none"):
            issues.append("not_ready readiness probe must return 503 with non-none error_category")

    elif probe_name == "optional_sources":
        if status not in OPTIONAL_ENDPOINT_STATUSES:
            issues.append(f"invalid optional_sources status: {status!r}")
        if err not in OPTIONAL_ENDPOINT_ERRORS:
            issues.append(f"invalid optional_sources error_category: {err!r}")
        if http_status != 200:
            issues.append("non-gating optional_sources endpoint must return HTTP 200")
        if status == "healthy" and err != "none":
            issues.append("healthy optional_sources must use error_category='none'")
        if status in {"degraded", "disabled"} and err == "none":
            issues.append("degraded/disabled optional_sources must specify non-none error_category")

    elif probe_name == "unknown":
        if status not in UNKNOWN_STATUSES or err not in UNKNOWN_ERRORS:
            issues.append("invalid unknown-route category")
        if http_status not in {404, 405}:
            issues.append("unknown-route status must be 404 or 405")

    return issues


# ---------------------------------------------------------------------------
# Independent probe evaluators
# ---------------------------------------------------------------------------


def evaluate_startup_probe(state: ServiceProbeState) -> ProbeDecision:
    """Evaluate /startupz: bootstrap & passive-mode latch only (ignores DB post-latch & optional sources)."""
    if not state.startup_probe_enabled:
        return ProbeDecision(
            503,
            {"probe": "startup", "status": "disabled", "error_category": "probe_disabled"},
        )
    if state.startup_failed or not state.passive_discovery_only:
        return ProbeDecision(
            503,
            {"probe": "startup", "status": "failed", "error_category": "startup_config_invalid"},
        )
    if not state.startup_completed:
        return ProbeDecision(
            503,
            {"probe": "startup", "status": "starting", "error_category": "startup_in_progress"},
        )
    return ProbeDecision(
        200,
        {"probe": "startup", "status": "started", "error_category": "none"},
    )


def evaluate_liveness_probe(state: ServiceProbeState) -> ProbeDecision:
    """Evaluate /healthz: checks the process ONLY.

    Never reads db_state, db_checker, draining, or optional_adapters.
    """
    if not state.liveness_probe_enabled:
        return ProbeDecision(
            503,
            {"probe": "liveness", "status": "unhealthy", "error_category": "probe_disabled"},
        )
    if state.process_panicked:
        return ProbeDecision(
            503,
            {"probe": "liveness", "status": "unhealthy", "error_category": "process_panicked"},
        )
    if not state.process_alive or not state.event_loop_responsive:
        return ProbeDecision(
            503,
            {"probe": "liveness", "status": "unhealthy", "error_category": "process_unresponsive"},
        )
    return ProbeDecision(
        200,
        {"probe": "liveness", "status": "ok", "error_category": "none"},
    )


def evaluate_optional_sources(
    adapters: Sequence[OptionalAdapterState],
) -> tuple[str, ProbeDecision]:
    """Evaluate optional passive discovery adapters without affecting core readiness."""
    if not adapters:
        return (
            "disabled",
            ProbeDecision(
                200,
                {
                    "probe": "optional_sources",
                    "status": "disabled",
                    "error_category": "optional_sources_disabled",
                },
            ),
        )

    enabled_adapters = [a for a in adapters if a.enabled]
    if not enabled_adapters:
        return (
            "disabled",
            ProbeDecision(
                200,
                {
                    "probe": "optional_sources",
                    "status": "disabled",
                    "error_category": "optional_sources_disabled",
                },
            ),
        )

    if any(not a.installed for a in enabled_adapters):
        return (
            "degraded_missing_adapter",
            ProbeDecision(
                200,
                {
                    "probe": "optional_sources",
                    "status": "degraded",
                    "error_category": "optional_adapter_missing",
                },
            ),
        )

    if any((not a.reachable) or (not a.passive_only) or a.compute_execution_requested for a in enabled_adapters):
        return (
            "degraded_unavailable",
            ProbeDecision(
                200,
                {
                    "probe": "optional_sources",
                    "status": "degraded",
                    "error_category": "optional_source_unavailable",
                },
            ),
        )

    return (
        "healthy",
        ProbeDecision(
            200,
            {
                "probe": "optional_sources",
                "status": "healthy",
                "error_category": "none",
            },
        ),
    )


def _run_db_check_with_deadline(
    checker: Callable[[], DatabaseProbeSnapshot],
    deadline_ms: int,
) -> DatabaseProbeSnapshot:
    """Run a database health check bounded by deadline_ms without leaking exceptions."""
    result_holder: dict[str, DatabaseProbeSnapshot] = {}
    failed = {"error": False}
    done = threading.Event()

    def _worker() -> None:
        try:
            result_holder["snap"] = checker()
        except Exception:  # noqa: BLE001 - scrubbed to closed-set category
            failed["error"] = True
        finally:
            done.set()

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    finished = done.wait(timeout=max(0.001, deadline_ms / 1000.0))
    if not finished:
        return DatabaseProbeSnapshot(reachable=False, timed_out=True)
    if failed["error"] or "snap" not in result_holder:
        return DatabaseProbeSnapshot(reachable=False, timed_out=False)
    return result_holder["snap"]


def _probe_connected_socket(
    sock: socket.socket,
    *,
    timeout_ms: int,
    expect_banner: bool,
    template: DatabaseProbeSnapshot,
) -> DatabaseProbeSnapshot:
    """Read an optional banner from a connected socket within timeout_ms."""
    deadline_s = max(0.001, timeout_ms / 1000.0)
    try:
        sock.settimeout(deadline_s)
        if expect_banner:
            data = sock.recv(64)
            if not data:
                return DatabaseProbeSnapshot(
                    reachable=False,
                    timed_out=False,
                    present_schemas=template.present_schemas,
                    schema_revision=template.schema_revision,
                    allowed_revisions=template.allowed_revisions,
                    pending_migrations=template.pending_migrations,
                    ledger_checksum_valid=template.ledger_checksum_valid,
                    unit_records_isolated_to_user_data=template.unit_records_isolated_to_user_data,
                )
    except TimeoutError:
        return DatabaseProbeSnapshot(
            reachable=False,
            timed_out=True,
            present_schemas=template.present_schemas,
            schema_revision=template.schema_revision,
            allowed_revisions=template.allowed_revisions,
            pending_migrations=template.pending_migrations,
            ledger_checksum_valid=template.ledger_checksum_valid,
            unit_records_isolated_to_user_data=template.unit_records_isolated_to_user_data,
        )
    except OSError:
        return DatabaseProbeSnapshot(
            reachable=False,
            timed_out=False,
            present_schemas=template.present_schemas,
            schema_revision=template.schema_revision,
            allowed_revisions=template.allowed_revisions,
            pending_migrations=template.pending_migrations,
            ledger_checksum_valid=template.ledger_checksum_valid,
            unit_records_isolated_to_user_data=template.unit_records_isolated_to_user_data,
        )

    return DatabaseProbeSnapshot(
        reachable=True,
        timed_out=False,
        present_schemas=template.present_schemas,
        schema_revision=template.schema_revision,
        allowed_revisions=template.allowed_revisions,
        pending_migrations=template.pending_migrations,
        ledger_checksum_valid=template.ledger_checksum_valid,
        unit_records_isolated_to_user_data=template.unit_records_isolated_to_user_data,
    )


def probe_socket_database_endpoint(
    sock_factory: Callable[[], socket.socket],
    *,
    timeout_ms: int = 1500,
    expect_banner: bool = True,
    base_snapshot: DatabaseProbeSnapshot | None = None,
) -> DatabaseProbeSnapshot:
    """Probe a connected socket returned by sock_factory (supports AF_UNIX socketpair in sandboxes)."""
    template = base_snapshot or DatabaseProbeSnapshot()
    try:
        sock = sock_factory()
    except TimeoutError:
        return DatabaseProbeSnapshot(reachable=False, timed_out=True)
    except OSError:
        return DatabaseProbeSnapshot(reachable=False, timed_out=False)
    with sock:
        return _probe_connected_socket(
            sock,
            timeout_ms=timeout_ms,
            expect_banner=expect_banner,
            template=template,
        )


def probe_tcp_database_endpoint(
    host: str,
    port: int,
    *,
    timeout_ms: int = 1500,
    expect_banner: bool = True,
    base_snapshot: DatabaseProbeSnapshot | None = None,
) -> DatabaseProbeSnapshot:
    """Probe a local loopback synthetic database TCP socket with a hard deadline."""
    template = base_snapshot or DatabaseProbeSnapshot()
    deadline_s = max(0.001, timeout_ms / 1000.0)
    try:
        with socket.create_connection((host, port), timeout=deadline_s) as sock:
            return _probe_connected_socket(
                sock,
                timeout_ms=timeout_ms,
                expect_banner=expect_banner,
                template=template,
            )
    except TimeoutError:
        return DatabaseProbeSnapshot(
            reachable=False,
            timed_out=True,
            present_schemas=template.present_schemas,
            schema_revision=template.schema_revision,
            allowed_revisions=template.allowed_revisions,
            pending_migrations=template.pending_migrations,
            ledger_checksum_valid=template.ledger_checksum_valid,
            unit_records_isolated_to_user_data=template.unit_records_isolated_to_user_data,
        )
    except OSError:
        return DatabaseProbeSnapshot(
            reachable=False,
            timed_out=False,
            present_schemas=template.present_schemas,
            schema_revision=template.schema_revision,
            allowed_revisions=template.allowed_revisions,
            pending_migrations=template.pending_migrations,
            ledger_checksum_valid=template.ledger_checksum_valid,
            unit_records_isolated_to_user_data=template.unit_records_isolated_to_user_data,
        )


def evaluate_readiness_probe(
    state: ServiceProbeState,
    *,
    db_deadline_ms: int = 1500,
) -> ProbeDecision:
    """Evaluate /readyz: verifies startup, drain, DB connectivity, and 3-collection schema."""
    def _not_ready(error_category: str, optional_category: str = "not_evaluated") -> ProbeDecision:
        return ProbeDecision(
            503,
            {
                "probe": "readiness",
                "status": "not_ready",
                "error_category": error_category,
                "optional_sources": optional_category,
            },
        )

    if not state.readiness_probe_enabled:
        return _not_ready("probe_disabled")
    if state.startup_failed or not state.passive_discovery_only:
        return _not_ready("startup_config_invalid")
    if not state.startup_completed:
        return _not_ready("startup_in_progress")
    if state.draining:
        return _not_ready("instance_draining")

    db_snap = (
        _run_db_check_with_deadline(state.db_checker, db_deadline_ms)
        if state.db_checker is not None
        else state.db_state
    )

    if db_snap.timed_out:
        return _not_ready("database_timeout")
    if not db_snap.reachable:
        return _not_ready("database_unavailable")
    if not db_snap.unit_records_isolated_to_user_data:
        return _not_ready("schema_isolation_violation")
    if not set(THREE_COLLECTIONS).issubset(set(db_snap.present_schemas)):
        return _not_ready("missing_required_schema")
    if not db_snap.ledger_checksum_valid:
        return _not_ready("ledger_checksum_mismatch")
    if db_snap.pending_migrations:
        return _not_ready("pending_migrations")
    if db_snap.schema_revision is None or db_snap.schema_revision not in db_snap.allowed_revisions:
        return _not_ready("schema_incompatible")

    optional_category, _ = evaluate_optional_sources(state.optional_adapters)
    return ProbeDecision(
        200,
        {
            "probe": "readiness",
            "status": "ready",
            "error_category": "none",
            "optional_sources": optional_category,
        },
    )


# ---------------------------------------------------------------------------
# Multi-replica database outage simulation (proves zero mass restarts)
# ---------------------------------------------------------------------------


def simulate_database_outage_cluster(
    replicas: Sequence[ServiceProbeState],
) -> dict[str, Any]:
    """Simulate a cluster-wide DB outage & recovery across replicas.

    Verifies that readiness drops across all replicas during DB outage while
    liveness remains 200 OK on every replica (triggering 0 restarts).
    """
    outage_results: list[dict[str, Any]] = []
    restarts_triggered = 0
    for replica in replicas:
        outage_state = ServiceProbeState(
            startup_completed=replica.startup_completed,
            startup_failed=replica.startup_failed,
            startup_probe_enabled=replica.startup_probe_enabled,
            liveness_probe_enabled=replica.liveness_probe_enabled,
            readiness_probe_enabled=replica.readiness_probe_enabled,
            process_alive=replica.process_alive,
            event_loop_responsive=replica.event_loop_responsive,
            process_panicked=replica.process_panicked,
            draining=replica.draining,
            passive_discovery_only=replica.passive_discovery_only,
            compute_opt_in_granted=replica.compute_opt_in_granted,
            db_state=DatabaseProbeSnapshot(reachable=False),
            optional_adapters=replica.optional_adapters,
        )
        startup_dec = evaluate_startup_probe(outage_state)
        liveness_dec = evaluate_liveness_probe(outage_state)
        readiness_dec = evaluate_readiness_probe(outage_state)
        if liveness_dec.http_status != 200:
            restarts_triggered += 1
        outage_results.append(
            {
                "startup_http": startup_dec.http_status,
                "liveness_http": liveness_dec.http_status,
                "readiness_http": readiness_dec.http_status,
                "readiness_error": readiness_dec.body["error_category"],
            }
        )

    recovered_ready = sum(
        1 for r in replicas if evaluate_readiness_probe(r).http_status == 200
    )

    return {
        "replica_count": len(replicas),
        "outage_ready_count": sum(1 for r in outage_results if r["readiness_http"] == 200),
        "outage_unready_count": sum(1 for r in outage_results if r["readiness_http"] == 503),
        "outage_liveness_ok_count": sum(1 for r in outage_results if r["liveness_http"] == 200),
        "restarts_triggered": restarts_triggered,
        "recovered_ready_count": recovered_ready,
        "outage_results": outage_results,
    }


# ---------------------------------------------------------------------------
# Local loopback HTTP probe server (100% offline, scrubbed headers)
# ---------------------------------------------------------------------------


class MutableProbeController:
    """Thread-safe holder allowing local tests to transition probe state live."""

    def __init__(self, initial_state: ServiceProbeState, *, db_deadline_ms: int = 1500) -> None:
        self._lock = threading.Lock()
        self._state = initial_state
        self.db_deadline_ms = db_deadline_ms

    def get_state(self) -> ServiceProbeState:
        with self._lock:
            return self._state

    def set_state(self, new_state: ServiceProbeState) -> None:
        with self._lock:
            self._state = new_state


def make_probe_handler(controller: MutableProbeController) -> type[BaseHTTPRequestHandler]:
    """Create a quiet HTTP/1.1 handler serving independent probes without leaking internals."""

    class IndependentProbeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self) -> str:
            return "uad-probe"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_decision(self, decision: ProbeDecision) -> None:
            body = (json.dumps(decision.body, sort_keys=True) + "\n").encode("utf-8")
            self.send_response(decision.http_status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            state = controller.get_state()
            if path == "/startupz":
                self._send_decision(evaluate_startup_probe(state))
                return
            if path == "/healthz":
                self._send_decision(evaluate_liveness_probe(state))
                return
            if path == "/readyz":
                self._send_decision(
                    evaluate_readiness_probe(state, db_deadline_ms=controller.db_deadline_ms)
                )
                return
            if path == "/health/optional-sources":
                _, decision = evaluate_optional_sources(state.optional_adapters)
                self._send_decision(decision)
                return
            self._send_decision(
                ProbeDecision(
                    404,
                    {
                        "probe": "unknown",
                        "status": "not_found",
                        "error_category": "unsupported_route",
                    },
                )
            )

        def do_POST(self) -> None:  # noqa: N802
            self._send_decision(
                ProbeDecision(
                    405,
                    {
                        "probe": "unknown",
                        "status": "method_not_allowed",
                        "error_category": "method_not_allowed",
                    },
                )
            )

    return IndependentProbeHandler


class _SocketPairHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client bound to one end of an AF_UNIX socketpair."""

    def __init__(self, client_sock: socket.socket, *, timeout_s: float = 3.0) -> None:
        super().__init__("127.0.0.1", 8080, timeout=timeout_s)
        self._preconnected = client_sock

    def connect(self) -> None:
        self.sock = self._preconnected


class LocalProbeEndpoint:
    """Manages an offline probe server with loopback TCP + AF_UNIX socketpair fallback."""

    def __init__(
        self,
        initial_state: ServiceProbeState,
        *,
        db_deadline_ms: int = 1500,
    ) -> None:
        self.controller = MutableProbeController(initial_state, db_deadline_ms=db_deadline_ms)
        self.handler_cls = make_probe_handler(self.controller)
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler_cls)
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
        except OSError:
            self.server = None

    def set_state(self, new_state: ServiceProbeState) -> None:
        self.controller.set_state(new_state)

    def _serve_socketpair(
        self,
        method: str,
        path: str,
        *,
        body: bytes = b"",
        timeout_s: float = 3.0,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        srv_sock, cli_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

        def _serve() -> None:
            try:
                self.handler_cls(srv_sock, ("127.0.0.1", 0), None)
            finally:
                try:
                    srv_sock.close()
                except OSError:
                    pass

        worker = threading.Thread(target=_serve, daemon=True)
        worker.start()
        conn = _SocketPairHTTPConnection(cli_sock, timeout_s=timeout_s)
        headers: dict[str, str] = {"Connection": "close"}
        if body:
            headers["Content-Length"] = str(len(body))
        try:
            conn.request(method, path, body=body if body else None, headers=headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            raw = resp.read().decode("utf-8")
            return resp.status, resp_headers, json.loads(raw)
        finally:
            conn.close()
            worker.join(timeout=2.0)

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes = b"",
        timeout_s: float = 3.0,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        if self.server is not None:
            host, port = self.server.server_address[:2]
            conn = http.client.HTTPConnection(str(host), int(port), timeout=timeout_s)
            headers: dict[str, str] = {"Connection": "close"}
            if body:
                headers["Content-Length"] = str(len(body))
            try:
                conn.request(method, path, body=body if body else None, headers=headers)
                resp = conn.getresponse()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                raw = resp.read().decode("utf-8")
                return resp.status, resp_headers, json.loads(raw)
            except OSError:
                pass
            finally:
                conn.close()
        return self._serve_socketpair(method, path, body=body, timeout_s=timeout_s)

    def close(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=2.0)
            self.thread = None


def start_local_probe_server(
    initial_state: ServiceProbeState,
    *,
    db_deadline_ms: int = 1500,
) -> LocalProbeEndpoint:
    """Start an offline HTTP probe endpoint (loopback TCP with AF_UNIX socketpair fallback)."""
    return LocalProbeEndpoint(initial_state, db_deadline_ms=db_deadline_ms)


def http_get_probe(
    endpoint: LocalProbeEndpoint,
    path: str,
    *,
    timeout_s: float = 3.0,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Perform an offline HTTP GET against a running LocalProbeEndpoint."""
    return endpoint.request("GET", path, timeout_s=timeout_s)


# ---------------------------------------------------------------------------
# Fixture loading & scenario runner
# ---------------------------------------------------------------------------


def state_from_fixture_dict(raw: Mapping[str, Any]) -> ServiceProbeState:
    """Build a ServiceProbeState from a synthetic fixture case input dict."""
    db_raw = raw.get("database", {})
    db_snap = DatabaseProbeSnapshot(
        reachable=bool(db_raw.get("reachable", True)),
        timed_out=bool(db_raw.get("timed_out", False)),
        present_schemas=tuple(db_raw.get("present_schemas", THREE_COLLECTIONS)),
        schema_revision=db_raw.get("schema_revision", "0002"),
        allowed_revisions=tuple(db_raw.get("allowed_revisions", ("0002",))),
        pending_migrations=tuple(db_raw.get("pending_migrations", ())),
        ledger_checksum_valid=bool(db_raw.get("ledger_checksum_valid", True)),
        unit_records_isolated_to_user_data=bool(
            db_raw.get("unit_records_isolated_to_user_data", True)
        ),
    )
    adapters = tuple(
        OptionalAdapterState(
            adapter_name=str(item["adapter_name"]),
            enabled=bool(item.get("enabled", True)),
            installed=bool(item.get("installed", True)),
            reachable=bool(item.get("reachable", True)),
            passive_only=bool(item.get("passive_only", True)),
            compute_execution_requested=bool(item.get("compute_execution_requested", False)),
        )
        for item in raw.get("optional_adapters", ())
    )
    return ServiceProbeState(
        startup_completed=bool(raw.get("startup_completed", True)),
        startup_failed=bool(raw.get("startup_failed", False)),
        startup_probe_enabled=bool(raw.get("startup_probe_enabled", True)),
        liveness_probe_enabled=bool(raw.get("liveness_probe_enabled", True)),
        readiness_probe_enabled=bool(raw.get("readiness_probe_enabled", True)),
        process_alive=bool(raw.get("process_alive", True)),
        event_loop_responsive=bool(raw.get("event_loop_responsive", True)),
        process_panicked=bool(raw.get("process_panicked", False)),
        draining=bool(raw.get("draining", False)),
        passive_discovery_only=bool(raw.get("passive_discovery_only", True)),
        compute_opt_in_granted=bool(raw.get("compute_opt_in_granted", False)),
        db_state=db_snap,
        optional_adapters=adapters,
    )


def evaluate_all_probes(
    state: ServiceProbeState,
    *,
    db_deadline_ms: int = 1500,
) -> dict[str, ProbeDecision]:
    """Evaluate all four probe endpoints and validate every response payload."""
    _, opt_dec = evaluate_optional_sources(state.optional_adapters)
    decisions = {
        "startup": evaluate_startup_probe(state),
        "liveness": evaluate_liveness_probe(state),
        "readiness": evaluate_readiness_probe(state, db_deadline_ms=db_deadline_ms),
        "optional_sources": opt_dec,
    }
    for name, dec in decisions.items():
        issues = validate_probe_response(name, dec.http_status, dec.body)
        if issues:
            raise ProbeContractError(f"{name} response validation failed: {issues}")
    return decisions


def load_fixtures(path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    """Load and parse the synthetic probe contract fixture bundle."""
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    """Run offline contract and fixture self-check."""
    fixtures = load_fixtures(DEFAULT_FIXTURE_PATH)
    contract_issues = validate_probe_contract(fixtures["contract"])
    if contract_issues:
        print(json.dumps({"ok": False, "contract_issues": contract_issues}, indent=2))
        return 1

    checked = 0
    for case in fixtures["scenarios"]:
        state = state_from_fixture_dict(case["input"])
        decisions = evaluate_all_probes(state)
        exp = case["expected"]
        for probe_key in ("startup", "liveness", "readiness"):
            dec = decisions[probe_key]
            assert dec.http_status == exp[probe_key]["http_status"], (case["case_id"], probe_key)
            assert dec.body["status"] == exp[probe_key]["status"], (case["case_id"], probe_key)
            assert dec.body["error_category"] == exp[probe_key]["error_category"], (
                case["case_id"],
                probe_key,
            )
            if probe_key == "readiness":
                assert dec.body["optional_sources"] == exp[probe_key]["optional_sources"], case[
                    "case_id"
                ]
        checked += 1

    cluster_summary = simulate_database_outage_cluster([ServiceProbeState() for _ in range(5)])
    assert cluster_summary["outage_ready_count"] == 0
    assert cluster_summary["outage_liveness_ok_count"] == 5
    assert cluster_summary["restarts_triggered"] == 0
    assert cluster_summary["recovered_ready_count"] == 5

    print(
        json.dumps(
            {
                "ok": True,
                "work_item": "UAD-E17-WP16-T01",
                "issue_ref": 1293,
                "scenarios_verified": checked,
                "outage_restarts_triggered": cluster_summary["restarts_triggered"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
