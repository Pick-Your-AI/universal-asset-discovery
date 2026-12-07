"""Executable bounded ingestion, backpressure, and drain verifier (UAD-E18-WP19-T01 #1361, ST01 #1383).

Drives only a disposable local ingestion stack with synthetic tenants and
adjustable ramp/burst inputs under configurable queue, memory, rate, and
recovery-deadline stop limits.

Python 3.12+ standard library only, composing the repository's existing
durable queue, budget limiter, envelope validator, canonical normalizer,
ingest lineage, lifecycle state machine, resource controls, and observability
metrics offline with synthetic fixtures.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any, Callable
import uuid

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_lifecycle.lifecycle import AgentLifecycle, LifecycleState  # noqa: E402
from uad_provenance.source_provenance import canonical, sha256  # noqa: E402
from uad_resource_controls.resource_controls import ResourceBudget  # noqa: E402

ALLOWED_EXECUTION_GRADES = frozenset(
    {"offline-synthetic", "offline-replay", "approved-isolated-runner"}
)

ENVELOPE_ID_NAMESPACE = uuid.UUID("19000000-0000-4000-8000-000000001361")

WORKLOAD_KEYS = frozenset(
    {
        "command",
        "commands",
        "exec",
        "execute",
        "run",
        "start",
        "start_workload",
        "workload",
        "attach_project",
        "project_url",
        "schedule",
        "enable_compute",
        "workload_started",
        "project_attach",
        "benchmark",
        "run_benchmarks",
        "workload_control",
        "control",
    }
)


def _load_repo_module(name: str, relative_path: str) -> Any:
    """Load a repository module by path, registering sys.modules prior to exec."""
    if name in sys.modules:
        return sys.modules[name]
    target = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {relative_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


durable_queue_mod = _load_repo_module(
    "e18_wp19_dep_durable_queue",
    "services/ingest/queue/durable/durable_queue.py",
)
limits_budgets_mod = _load_repo_module(
    "e18_wp19_dep_limits_budgets",
    "services/api/limits/budgets/limits_budgets.py",
)
envelope_validator = _load_repo_module(
    "e18_wp19_dep_envelope_validator",
    "services/ingest/validate/envelope/envelope_validator.py",
)
canonical_normalizer = _load_repo_module(
    "e18_wp19_dep_canonical_normalizer",
    "services/ingest/normalize/canonical/canonical_normalizer.py",
)
ingest_lineage = _load_repo_module(
    "e18_wp19_dep_ingest_lineage",
    "services/ingest/provenance/lineage/ingest_lineage.py",
)
ingest_metrics_mod = _load_repo_module(
    "e18_wp19_dep_ingest_metrics",
    "services/ingest/observability/metrics/ingest_metrics.py",
)


class BoundedIngestionError(Exception):
    """Base error for bounded ingestion and drain verification."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class UnsupportedWorkloadOrGradeError(BoundedIngestionError):
    """Raised when execution grade, passive boundary, or input schema is unsupported."""


class BackpressureError(BoundedIngestionError):
    """Raised when an explicit backpressure refusal is encountered in strict mode."""


class RecoveryTimeoutError(BoundedIngestionError):
    """Raised when queue drain fails to recover below threshold before deadline."""


class IntegrityInvariantError(BoundedIngestionError):
    """Raised when queue/memory limits or exact-once acknowledged-vs-stored invariants fail."""


class VirtualClock:
    """Deterministic virtual clock returning epoch seconds and ISO-8601 UTC strings."""

    def __init__(self, initial: float = 1_782_907_200.0) -> None:
        self._now = float(initial)

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        if seconds < 0:
            raise ValueError("virtual clock cannot move backwards")
        self._now += seconds
        return self._now

    def iso(self) -> str:
        return datetime.fromtimestamp(self._now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class IngestionLimits:
    """Configurable bounds and stop limits for the disposable local stack."""

    max_queue_depth: int
    max_memory_bytes: int
    recovery_threshold: int = 0
    drain_deadline_seconds: float = 30.0
    max_inflight_per_tenant: int = 2
    lease_seconds: float = 30.0
    max_attempts: int = 5
    tenant_rate_per_sec: float | None = None
    tenant_burst: int | None = None
    max_total_submitted: int | None = None
    max_ticks: int | None = None
    stop_on_consecutive_backpressure: int | None = None

    def __post_init__(self) -> None:
        if self.max_queue_depth < 1:
            raise ValueError("max_queue_depth must be >= 1")
        if self.max_memory_bytes < 1:
            raise ValueError("max_memory_bytes must be >= 1")
        if not 0 <= self.recovery_threshold <= self.max_queue_depth:
            raise ValueError("recovery_threshold must be within [0, max_queue_depth]")
        if self.drain_deadline_seconds <= 0:
            raise ValueError("drain_deadline_seconds must be > 0")
        if self.max_inflight_per_tenant < 1:
            raise ValueError("max_inflight_per_tenant must be >= 1")


@dataclass(frozen=True)
class SubmissionResult:
    """Explicit outcome of submitting one synthetic observation envelope."""

    status: str  # "accepted" | "duplicate" | "backpressure" | "rejected" | "unsupported"
    ack_id: str | None
    reason: str
    retry_after_seconds: float | None = None
    queue_depth: int = 0
    memory_bytes: int = 0
    record_key: str | None = None


@dataclass(frozen=True)
class HighWaterMetrics:
    """Peak load and admission counters captured before/during drain."""

    peak_queue_depth: int
    peak_memory_bytes: int
    max_queue_depth_limit: int
    max_memory_bytes_limit: int
    total_submitted: int
    acknowledged_count: int
    duplicate_count: int
    backpressure_count: int
    rejected_count: int
    unsupported_count: int
    backpressure_by_reason: dict[str, int]


@dataclass(frozen=True)
class RecoveryMetrics:
    """Drain, recovery-after-burst, and exact-once reconciliation metrics."""

    producers_stopped: bool
    lifecycle_state: str
    drained_count: int
    final_queue_depth: int
    final_memory_bytes: int
    recovery_threshold: int
    drain_elapsed_seconds: float
    drain_deadline_seconds: float
    recovered_before_deadline: bool
    acknowledged_ids_count: int
    final_stored_ids_count: int
    missing_from_store_count: int
    unexpected_in_store_count: int
    duplicate_store_count: int
    silent_loss_count: int
    dead_letter_count: int
    exact_once_verified: bool


@dataclass(frozen=True)
class RampAndBurstReport:
    """Combined report from running ramp/burst phases and post-burst recovery drain."""

    high_water: HighWaterMetrics
    recovery: RecoveryMetrics
    stopped_by_limit: str | None
    backpressured_events: tuple[dict[str, Any], ...]
    acknowledged_ids: tuple[str, ...]
    final_stored_ids: tuple[str, ...]
    exporter_validation_errors: tuple[str, ...]


def _keys_at_any_depth(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            found.add(str(key))
            found |= _keys_at_any_depth(child)
    elif isinstance(value, list):
        for child in value:
            found |= _keys_at_any_depth(child)
    return found


def _deterministic_envelope_id(tenant_id: str, source_id: str, source_record_id: str) -> str:
    key = f"{tenant_id}\x1f{source_id}\x1f{source_record_id}"
    return str(uuid.uuid5(ENVELOPE_ID_NAMESPACE, key)).lower()


def _raw_hex_digest(raw_value: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(raw_value)).hexdigest()


def _source_namespace(source: str) -> str:
    if source == "foldingathome":
        return "fah"
    if source in ("boinc", "osquery", "fleet"):
        return source
    return "other"


class BoundedLocalIngestionStack:
    """Disposable local ingestion stack enforcing queue, memory, backpressure, and drain bounds."""

    def __init__(
        self,
        db_path: Path,
        limits: IngestionLimits,
        *,
        clock: VirtualClock | None = None,
        execution_grade: str = "offline-synthetic",
    ) -> None:
        self.db_path = Path(db_path)
        self.limits = limits
        self.clock = clock if clock is not None else VirtualClock()
        self.execution_grade = execution_grade
        self._resource_budget = ResourceBudget(max_queue_depth=limits.max_queue_depth)
        self.queue = durable_queue_mod.DurableQueue(
            str(self.db_path),
            self.clock,
            lease_seconds=limits.lease_seconds,
            max_attempts=limits.max_attempts,
            max_inflight_per_tenant=limits.max_inflight_per_tenant,
        )
        self._init_collection_tables()

        limiter_config = None
        if limits.tenant_rate_per_sec is not None and limits.tenant_burst is not None:
            limiter_config = {
                "ingestion": {
                    "rate": float(limits.tenant_rate_per_sec),
                    "burst": int(limits.tenant_burst),
                }
            }
        self._limiter = (
            limits_budgets_mod.BudgetLimiter(clock=self.clock, limits=limiter_config)
            if limiter_config is not None
            else None
        )
        self.metrics = ingest_metrics_mod.IngestMetrics(
            trace_key=b"synthetic-e18-wp19-trace-key-test"
        )
        self.exporter = ingest_metrics_mod.InProcessExporter(self.metrics)

        self.lifecycle = AgentLifecycle()
        self.lifecycle.start()
        self.lifecycle.ready()

        # In-memory bounded payload cache keyed by envelope_id (released on ack/dead-letter).
        self._in_flight_envelopes: dict[str, tuple[str, dict[str, Any]]] = {}
        self._queued_bytes: dict[str, int] = {}

        # Tracking sets for strict reconciliation of acknowledged vs stored IDs.
        self._acknowledged_ids: list[str] = []
        self._acknowledged_id_set: set[str] = set()
        self._idempotency_index: dict[tuple[str, str, str], tuple[str, str]] = {}

        # High-water and explicit refusal counters.
        self.peak_queue_depth = 0
        self.peak_memory_bytes = 0
        self.total_submitted = 0
        self.duplicate_count = 0
        self.backpressure_count = 0
        self.rejected_count = 0
        self.unsupported_count = 0
        self.backpressure_by_reason: dict[str, int] = {}
        self.unsupported_inputs: list[dict[str, Any]] = []
        self.rejected_inputs: list[dict[str, Any]] = []
        self.producers_stopped = False
        self._drained_count = 0
        self._closed = False

    def _init_collection_tables(self) -> None:
        with self.queue._tx() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS user_data_observations (
                    envelope_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    observation_id TEXT NOT NULL,
                    source_namespace TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    raw_sha256 TEXT NOT NULL,
                    raw_value_json TEXT NOT NULL,
                    normalized_value_json TEXT NOT NULL,
                    catalog_id TEXT,
                    match_confidence REAL,
                    apply_count INTEGER NOT NULL DEFAULT 1,
                    stored_at REAL NOT NULL,
                    UNIQUE (tenant_id, source_id, source_record_id)
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS hardware_catalog_projections (
                    projection_key TEXT PRIMARY KEY,
                    record_kind TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    field_name TEXT NOT NULL,
                    projection_json TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    raw_digest TEXT NOT NULL
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS software_catalog_projections (
                    projection_key TEXT PRIMARY KEY,
                    record_kind TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    field_name TEXT NOT NULL,
                    projection_json TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_record_id TEXT NOT NULL,
                    raw_digest TEXT NOT NULL
                )
                """
            )

    def close(self) -> None:
        if not self._closed:
            self.queue.close()
            self._closed = True

    def current_queue_depth(self) -> int:
        counts = self.queue.counts()
        return int(counts["ready"]) + int(counts["leased"])

    def current_memory_bytes(self) -> int:
        return sum(self._queued_bytes.values())

    def acknowledged_ids(self) -> list[str]:
        return list(self._acknowledged_ids)

    def final_stored_ids(self) -> list[str]:
        rows = self.queue.db.execute(
            "SELECT envelope_id FROM user_data_observations ORDER BY rowid"
        ).fetchall()
        return [row[0] for row in rows]

    def user_data_rows(self) -> list[dict[str, Any]]:
        rows = self.queue.db.execute(
            """
            SELECT envelope_id, tenant_id, device_id, source_id, source_record_id,
                   observation_id, source_namespace, observed_at, ingested_at,
                   raw_sha256, raw_value_json, normalized_value_json,
                   catalog_id, match_confidence, apply_count
            FROM user_data_observations
            ORDER BY rowid
            """
        ).fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "envelope_id": r[0],
                    "tenant_id": r[1],
                    "device_id": r[2],
                    "source_id": r[3],
                    "source_record_id": r[4],
                    "observation_id": r[5],
                    "source_namespace": r[6],
                    "observed_at": r[7],
                    "ingested_at": r[8],
                    "raw_sha256": r[9],
                    "raw_value": json.loads(r[10]),
                    "normalized_value": json.loads(r[11]),
                    "catalog_id": r[12],
                    "match_confidence": r[13],
                    "apply_count": r[14],
                }
            )
        return out

    def catalog_projections(self, collection: str) -> list[dict[str, Any]]:
        if collection == "hardware_catalog":
            table = "hardware_catalog_projections"
        elif collection == "software_catalog":
            table = "software_catalog_projections"
        else:
            raise ValueError(f"unknown catalog collection {collection!r}")
        rows = self.queue.db.execute(
            f"SELECT projection_json FROM {table} ORDER BY rowid"
        ).fetchall()
        return [json.loads(r[0]) for r in rows]

    def _record_metric(
        self,
        *,
        receipt_id: str,
        stage: str,
        outcome: str,
        source_namespace: str,
        error_class: str | None = None,
        error: str | None = None,
    ) -> None:
        ts = self.clock.iso()
        event: dict[str, Any] = {
            "receipt_id": receipt_id,
            "stage": stage,
            "outcome": outcome,
            "source_namespace": source_namespace,
            "received_at": ts,
            "started_at": ts,
            "finished_at": ts,
        }
        if error_class is not None:
            event["error_class"] = error_class
        if error is not None:
            event["error"] = error
        self.metrics.record(event)

    def _record_backpressure(
        self,
        *,
        reason: str,
        retry_after_seconds: float,
        record_key: str | None,
        source_namespace: str,
        metric_receipt: str,
    ) -> SubmissionResult:
        self.backpressure_count += 1
        self.backpressure_by_reason[reason] = self.backpressure_by_reason.get(reason, 0) + 1
        self._record_metric(
            receipt_id=metric_receipt,
            stage="receive",
            outcome="rejected",
            source_namespace=source_namespace,
            error_class="other",
            error=f"backpressure: {reason}",
        )
        return SubmissionResult(
            status="backpressure",
            ack_id=None,
            reason=reason,
            retry_after_seconds=retry_after_seconds,
            queue_depth=self.current_queue_depth(),
            memory_bytes=self.current_memory_bytes(),
            record_key=record_key,
        )

    def _record_unsupported(
        self,
        code: str,
        detail: str,
        *,
        record_key: str | None,
        source_namespace: str,
        metric_receipt: str,
    ) -> SubmissionResult:
        self.unsupported_count += 1
        self.unsupported_inputs.append({"code": code, "detail": detail, "record_key": record_key})
        self._record_metric(
            receipt_id=metric_receipt,
            stage="validate_seal",
            outcome="rejected",
            source_namespace=source_namespace,
            error_class="schema_violation",
            error=f"unsupported: {code}",
        )
        return SubmissionResult(
            status="unsupported",
            ack_id=None,
            reason=code,
            queue_depth=self.current_queue_depth(),
            memory_bytes=self.current_memory_bytes(),
            record_key=record_key,
        )

    def _record_rejected(
        self,
        code: str,
        detail: str,
        *,
        record_key: str | None,
        source_namespace: str,
        metric_receipt: str,
        error_class: str = "schema_violation",
    ) -> SubmissionResult:
        self.rejected_count += 1
        self.rejected_inputs.append({"code": code, "detail": detail, "record_key": record_key})
        self._record_metric(
            receipt_id=metric_receipt,
            stage="validate_seal",
            outcome="rejected",
            source_namespace=source_namespace,
            error_class=error_class,
            error=f"rejected: {code}",
        )
        return SubmissionResult(
            status="rejected",
            ack_id=None,
            reason=code,
            queue_depth=self.current_queue_depth(),
            memory_bytes=self.current_memory_bytes(),
            record_key=record_key,
        )

    def submit_event(
        self,
        *,
        tenant_id: str,
        source: str,
        envelope: Any,
        evidence_grade: str | None = None,
        compute_opt_in_granted: bool = False,
        headers: dict[str, str] | None = None,
    ) -> SubmissionResult:
        """Submit one synthetic observation envelope with strict bounds and explicit backpressure."""
        if self.producers_stopped or self.lifecycle.state != LifecycleState.READY:
            return self._record_rejected(
                "producers_stopped",
                f"ingestion stack is in state {self.lifecycle.state.value}; producers stopped",
                record_key=None,
                source_namespace=_source_namespace(source),
                metric_receipt="stopped-submission",
            )

        self.total_submitted += 1
        ns = _source_namespace(source)
        record_key = (
            envelope.get("source_record_id")
            if isinstance(envelope, dict) and isinstance(envelope.get("source_record_id"), str)
            else None
        )
        metric_receipt = f"rcpt-{self.total_submitted}"

        # 1. Execution grade & passive discovery boundary (fail closed, explicitly recorded).
        active_grade = evidence_grade if evidence_grade is not None else self.execution_grade
        if active_grade not in ALLOWED_EXECUTION_GRADES:
            return self._record_unsupported(
                "unsupported_execution_grade",
                f"grade {active_grade!r} is not synthetic or approved isolated runner",
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )
        if compute_opt_in_granted:
            return self._record_unsupported(
                "passive_boundary_violation",
                "passive discovery forbids active compute participation without separate opt-in",
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )
        if not isinstance(envelope, dict):
            return self._record_unsupported(
                "invalid_type",
                "envelope must be a JSON object",
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )
        if not isinstance(tenant_id, str) or not tenant_id:
            return self._record_rejected(
                "invalid_tenant",
                "tenant_id must be a non-empty UUID",
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )

        schema_ver = envelope.get("schema_version")
        if schema_ver not in envelope_validator.SUPPORTED_SCHEMA_VERSIONS:
            return self._record_unsupported(
                "unsupported_schema_version",
                f"schema_version {schema_ver!r} is unsupported",
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )
        if source not in envelope_validator.SOURCE_PAYLOAD_SCHEMAS:
            return self._record_unsupported(
                "unsupported_source",
                f"source {source!r} is unsupported",
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )

        # Reject workload/control keys at any depth before buffering.
        found_workload_keys = WORKLOAD_KEYS.intersection(
            _keys_at_any_depth([envelope.get("raw_value"), envelope.get("normalized_value")])
        )
        if found_workload_keys:
            return self._record_rejected(
                "passive_phase1_violation",
                f"workload/control keys prohibited: {sorted(found_workload_keys)}",
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
                error_class="workload_key",
            )

        # Validate v1 envelope contract strictly.
        validation = envelope_validator.validate_observation(envelope, source=source)
        if not validation["valid"]:
            first = validation["errors"][0]
            return self._record_rejected(
                first["code"],
                first.get("detail", first["path"]),
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )

        try:
            ingest_lineage.build_lineage(envelope)
        except ingest_lineage.LineageError as exc:
            return self._record_rejected(
                exc.code,
                exc.detail,
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )

        env_copy = copy.deepcopy(envelope)
        encoded_bytes = json.dumps(env_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
        event_bytes = len(encoded_bytes)
        if event_bytes > self.limits.max_memory_bytes:
            return self._record_rejected(
                "single_event_exceeds_memory_limit",
                f"event size {event_bytes} exceeds max_memory_bytes {self.limits.max_memory_bytes}",
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )

        # 2. Idempotency check (retry of already-acknowledged event does not consume new queue slot).
        idem_key = (tenant_id, env_copy["source_id"], env_copy["source_record_id"])
        raw_hex = _raw_hex_digest(env_copy["raw_value"])
        envelope_id = _deterministic_envelope_id(*idem_key)

        prior = self._idempotency_index.get(idem_key)
        if prior is not None:
            prior_id, prior_hex = prior
            if prior_hex != raw_hex:
                return self._record_rejected(
                    "idempotency_digest_conflict",
                    f"source_record_id {record_key!r} already accepted with different raw digest",
                    record_key=record_key,
                    source_namespace=ns,
                    metric_receipt=prior_id,
                    error_class="digest_mismatch",
                )
            self.duplicate_count += 1
            self._record_metric(
                receipt_id=prior_id,
                stage="persist_raw",
                outcome="duplicate",
                source_namespace=ns,
            )
            return SubmissionResult(
                status="duplicate",
                ack_id=prior_id,
                reason="idempotent_replay",
                queue_depth=self.current_queue_depth(),
                memory_bytes=self.current_memory_bytes(),
                record_key=record_key,
            )

        # 3. Per-tenant rate/burst budget check (ignores untrusted client headers).
        if self._limiter is not None:
            decision = self._limiter.check(
                principal=f"collector:{env_copy['device_id']}",
                tenant=tenant_id,
                operation_class="ingestion",
                now=self.clock(),
                headers=headers,
            )
            if not decision["allowed"]:
                return self._record_backpressure(
                    reason="tenant_rate_limit",
                    retry_after_seconds=float(decision["retry_after_seconds"]),
                    record_key=record_key,
                    source_namespace=ns,
                    metric_receipt=metric_receipt,
                )

        # 4. Bounded queue depth check (explicit backpressure, never silent drop).
        cur_depth = self.current_queue_depth()
        if cur_depth >= self.limits.max_queue_depth:
            return self._record_backpressure(
                reason="queue_depth_limit",
                retry_after_seconds=0.25,
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )

        # 5. Bounded memory check (explicit backpressure, never silent drop).
        cur_mem = self.current_memory_bytes()
        if cur_mem + event_bytes > self.limits.max_memory_bytes:
            return self._record_backpressure(
                reason="memory_limit_exceeded",
                retry_after_seconds=0.25,
                record_key=record_key,
                source_namespace=ns,
                metric_receipt=metric_receipt,
            )

        # 6. Durable enqueue + tracking.
        self._record_metric(
            receipt_id=envelope_id,
            stage="receive",
            outcome="received",
            source_namespace=ns,
        )
        self.queue.enqueue(
            envelope_id,
            tenant_id,
            env_copy["device_id"],
            ns,
            raw_hex,
            kind="observation",
        )
        self._in_flight_envelopes[envelope_id] = (raw_hex, env_copy)
        self._queued_bytes[envelope_id] = event_bytes
        self._idempotency_index[idem_key] = (envelope_id, raw_hex)
        self._acknowledged_ids.append(envelope_id)
        self._acknowledged_id_set.add(envelope_id)

        new_depth = self.current_queue_depth()
        new_mem = self.current_memory_bytes()
        if new_depth > self.peak_queue_depth:
            self.peak_queue_depth = new_depth
        if new_mem > self.peak_memory_bytes:
            self.peak_memory_bytes = new_mem

        if new_depth > self.limits.max_queue_depth:
            raise IntegrityInvariantError(
                "queue_limit_breached",
                f"queue depth {new_depth} exceeded limit {self.limits.max_queue_depth}",
            )
        if new_mem > self.limits.max_memory_bytes:
            raise IntegrityInvariantError(
                "memory_limit_breached",
                f"memory bytes {new_mem} exceeded limit {self.limits.max_memory_bytes}",
            )

        self._record_metric(
            receipt_id=envelope_id,
            stage="queue_publish",
            outcome="published",
            source_namespace=ns,
        )
        return SubmissionResult(
            status="accepted",
            ack_id=envelope_id,
            reason="enqueued",
            queue_depth=new_depth,
            memory_bytes=new_mem,
            record_key=record_key,
        )

    def drain_one(
        self,
        *,
        worker_id: str = "worker-local-1",
        drain_step_seconds: float = 0.05,
        simulate_nack: bool = False,
        simulate_lease_expiry: bool = False,
    ) -> bool:
        """Lease, normalize, store exactly-once into collections, and ack one queued event."""
        lease = self.queue.lease(worker_id)
        if lease is None:
            return False

        if simulate_lease_expiry:
            # Worker stalls past lease expiry without acking; next lease redelivers safely.
            self.clock.advance(self.limits.lease_seconds + 1.0)
            return True

        if simulate_nack:
            self.queue.nack(lease, "simulated transient consumer error")
            self._record_metric(
                receipt_id=lease.envelope_id,
                stage="normalize",
                outcome="retried",
                source_namespace=lease.source_namespace,
                error_class="store_unavailable",
                error="simulated transient consumer error",
            )
            self.clock.advance(drain_step_seconds)
            return True

        payload_entry = self._in_flight_envelopes.get(lease.envelope_id)
        if payload_entry is None:
            self.queue.nack(lease, "missing in-memory payload for leased envelope")
            return True

        raw_hex, env = payload_entry
        norm = canonical_normalizer.normalize_record(env)
        if not norm["ok"]:
            self.queue.nack(lease, f"normalization failed: {norm['errors']}")
            return True

        proj = norm["catalog_projection"]
        leaks = canonical_normalizer.projection_leaks_unit_identity(proj)
        if leaks:
            raise IntegrityInvariantError(
                "catalog_unit_leak",
                f"catalog projection leaked unit identity keys: {leaks}",
            )

        obs = norm["observation"]
        collection = (
            "hardware_catalog"
            if obs["observation_type"] == "hardware"
            else "software_catalog"
        )
        proj_table = (
            "hardware_catalog_projections"
            if collection == "hardware_catalog"
            else "software_catalog_projections"
        )
        proj_key = f"{env['source_id']}::{env['source_record_id']}::{proj['lineage']['raw_digest']}"
        stored_at = self.clock()

        def _apply_effect(db: Any) -> None:
            db.execute(
                """
                INSERT INTO user_data_observations (
                    envelope_id, tenant_id, device_id, source_id, source_record_id,
                    observation_id, source_namespace, observed_at, ingested_at,
                    raw_sha256, raw_value_json, normalized_value_json,
                    catalog_id, match_confidence, apply_count, stored_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    lease.envelope_id,
                    lease.tenant_id,
                    lease.device_id,
                    env["source_id"],
                    env["source_record_id"],
                    env["observation_id"],
                    lease.source_namespace,
                    env["observed_at"],
                    env["ingested_at"],
                    raw_hex,
                    json.dumps(env["raw_value"], sort_keys=True),
                    json.dumps(env["normalized_value"], sort_keys=True),
                    env.get("catalog_id"),
                    env.get("match_confidence"),
                    stored_at,
                ),
            )
            db.execute(
                f"""
                INSERT OR IGNORE INTO {proj_table} (
                    projection_key, record_kind, kind, field_name,
                    projection_json, source_id, source_record_id, raw_digest
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    proj_key,
                    proj["record_kind"],
                    proj["kind"],
                    proj["field_name"],
                    json.dumps(proj, sort_keys=True),
                    env["source_id"],
                    env["source_record_id"],
                    proj["lineage"]["raw_digest"],
                ),
            )

        applied = self.queue.apply_once("ingest_projector", lease, _apply_effect)
        acked = self.queue.ack(lease)
        if acked:
            self._queued_bytes.pop(lease.envelope_id, None)
            self._in_flight_envelopes.pop(lease.envelope_id, None)
            if applied:
                self._drained_count += 1
            self._record_metric(
                receipt_id=lease.envelope_id,
                stage="normalize",
                outcome="normalized",
                source_namespace=lease.source_namespace,
            )
            self._record_metric(
                receipt_id=lease.envelope_id,
                stage="project",
                outcome="projected",
                source_namespace=lease.source_namespace,
            )
        self.clock.advance(drain_step_seconds)
        return True

    def high_water_metrics(self) -> HighWaterMetrics:
        return HighWaterMetrics(
            peak_queue_depth=self.peak_queue_depth,
            peak_memory_bytes=self.peak_memory_bytes,
            max_queue_depth_limit=self.limits.max_queue_depth,
            max_memory_bytes_limit=self.limits.max_memory_bytes,
            total_submitted=self.total_submitted,
            acknowledged_count=len(self._acknowledged_id_set),
            duplicate_count=self.duplicate_count,
            backpressure_count=self.backpressure_count,
            rejected_count=self.rejected_count,
            unsupported_count=self.unsupported_count,
            backpressure_by_reason=dict(self.backpressure_by_reason),
        )

    def stop_producers_and_drain(
        self,
        *,
        drain_step_seconds: float = 0.05,
        max_drain_steps: int | None = None,
        worker_fn: Callable[[BoundedLocalIngestionStack], bool] | None = None,
    ) -> RecoveryMetrics:
        """Stop fixture producers, observe drain, and return recovery metrics."""
        self.producers_stopped = True
        if self.lifecycle.state == LifecycleState.READY:
            self.lifecycle.state = LifecycleState.DRAINING

        drain_start = self.clock()
        steps = 0
        while self.current_queue_depth() > self.limits.recovery_threshold:
            if max_drain_steps is not None and steps >= max_drain_steps:
                break
            if (self.clock() - drain_start) >= self.limits.drain_deadline_seconds:
                break
            if worker_fn is not None:
                progressed = worker_fn(self)
            else:
                progressed = self.drain_one(drain_step_seconds=drain_step_seconds)
            steps += 1
            if not progressed:
                # Check if delayed retries are waiting on visible_at; advance to next visible item.
                row = self.queue.db.execute(
                    "SELECT min(visible_at) FROM outbox WHERE state = 'ready'"
                ).fetchone()
                if row is not None and row[0] is not None and row[0] > self.clock():
                    jump = min(
                        row[0] - self.clock(),
                        max(0.0, self.limits.drain_deadline_seconds - (self.clock() - drain_start)),
                    )
                    if jump <= 0:
                        break
                    self.clock.advance(jump)
                else:
                    break

        drain_elapsed = round(self.clock() - drain_start, 6)
        counts = self.queue.counts()
        final_depth = int(counts["ready"]) + int(counts["leased"])
        final_mem = self.current_memory_bytes()
        dead_count = int(counts["dead"])
        recovered_before_deadline = (
            final_depth <= self.limits.recovery_threshold
            and drain_elapsed <= self.limits.drain_deadline_seconds
            and dead_count == 0
        )
        if recovered_before_deadline and self.lifecycle.state == LifecycleState.DRAINING:
            self.lifecycle.state = LifecycleState.STOPPED

        ack_set = set(self._acknowledged_ids)
        stored_list = self.final_stored_ids()
        stored_set = set(stored_list)
        missing = ack_set - stored_set
        unexpected = stored_set - ack_set
        duplicate_store_count = len(stored_list) - len(stored_set)
        processed_dups = self.queue.db.execute(
            "SELECT count(*) FROM user_data_observations WHERE apply_count > 1"
        ).fetchone()[0]
        duplicate_store_count += int(processed_dups)
        silent_loss_count = len(missing) + dead_count
        exact_once_verified = (
            len(missing) == 0
            and len(unexpected) == 0
            and duplicate_store_count == 0
            and dead_count == 0
            and ack_set == stored_set
        )

        return RecoveryMetrics(
            producers_stopped=self.producers_stopped,
            lifecycle_state=self.lifecycle.state.value,
            drained_count=self._drained_count,
            final_queue_depth=final_depth,
            final_memory_bytes=final_mem,
            recovery_threshold=self.limits.recovery_threshold,
            drain_elapsed_seconds=drain_elapsed,
            drain_deadline_seconds=self.limits.drain_deadline_seconds,
            recovered_before_deadline=recovered_before_deadline,
            acknowledged_ids_count=len(ack_set),
            final_stored_ids_count=len(stored_list),
            missing_from_store_count=len(missing),
            unexpected_in_store_count=len(unexpected),
            duplicate_store_count=duplicate_store_count,
            silent_loss_count=silent_loss_count,
            dead_letter_count=dead_count,
            exact_once_verified=exact_once_verified,
        )

    def verify_recovery_and_exact_once(self, recovery: RecoveryMetrics) -> None:
        """Assert queue/memory bounds, deadline recovery, and exact-once reconciliation."""
        if self.peak_queue_depth > self.limits.max_queue_depth:
            raise IntegrityInvariantError(
                "peak_queue_depth_exceeded",
                f"peak_queue_depth {self.peak_queue_depth} > {self.limits.max_queue_depth}",
            )
        if self.peak_memory_bytes > self.limits.max_memory_bytes:
            raise IntegrityInvariantError(
                "peak_memory_bytes_exceeded",
                f"peak_memory_bytes {self.peak_memory_bytes} > {self.limits.max_memory_bytes}",
            )
        if not recovery.recovered_before_deadline:
            raise RecoveryTimeoutError(
                "drain_deadline_exceeded",
                f"final_queue_depth={recovery.final_queue_depth} "
                f"(threshold={recovery.recovery_threshold}), "
                f"elapsed={recovery.drain_elapsed_seconds}s > "
                f"deadline={recovery.drain_deadline_seconds}s, "
                f"dead_letters={recovery.dead_letter_count}",
            )
        if not recovery.exact_once_verified:
            raise IntegrityInvariantError(
                "reconciliation_mismatch",
                f"missing={recovery.missing_from_store_count}, "
                f"unexpected={recovery.unexpected_in_store_count}, "
                f"duplicates={recovery.duplicate_store_count}, "
                f"silent_loss={recovery.silent_loss_count}",
            )


def make_synthetic_envelope(
    *,
    source: str,
    source_id: str,
    device_id: str,
    sequence: int,
    observed_at: str,
    ingested_at: str,
    field_name: str = "cpu_logical_processors",
    value: Any = 8,
    extra_raw: dict[str, Any] | None = None,
    record_prefix: str = "synthetic-e18-wp19",
) -> dict[str, Any]:
    """Build a valid synthetic v1 observation envelope for ramp/burst load testing."""
    obs_uuid = str(
        uuid.uuid5(ENVELOPE_ID_NAMESPACE, f"{record_prefix}:{source}:{device_id}:{sequence}")
    ).lower()
    if source == "boinc":
        raw_value: dict[str, Any] = {
            "p_ncpus": 8,
            "p_vendor": "SyntheticCPU",
            "p_model": f"Example Synthetic Model {sequence % 4}",
            "os_name": "Darwin",
            "os_version": "24.0.0-synthetic",
        }
        lineage_group = "boinc-native"
        collector_version = "boinc-passive-synthetic-1.0"
    elif source == "foldingathome":
        raw_value = {
            "cpus": 8,
            "os": "Linux",
            "os_version": "6.8-synthetic",
            "status": "paused",
        }
        lineage_group = "fah-native"
        collector_version = "fah-passive-synthetic-1.0"
    else:
        raw_value = {"p_ncpus": 8}
        lineage_group = f"{source}-native"
        collector_version = f"{source}-passive-synthetic-1.0"

    if extra_raw:
        raw_value.update(extra_raw)

    return {
        "source_id": source_id,
        "source_record_id": f"{record_prefix}-{sequence:05d}",
        "device_id": device_id,
        "observation_id": obs_uuid,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "collector_version": collector_version,
        "schema_version": "1.0.0",
        "raw_value": raw_value,
        "normalized_value": {
            "field_name": field_name,
            "value": value,
            "value_state": "observed",
            "specificity": "structured_attribute",
            "permission_state": "granted",
            "lineage_group": lineage_group,
            "derived_from_record_id": None,
            "passive_only": True,
        },
        "catalog_id": None,
        "match_confidence": None,
    }


def run_ramp_and_burst(
    stack: BoundedLocalIngestionStack,
    *,
    tenants: list[str],
    devices: list[str],
    sources: list[tuple[str, str]],
    ramp_stages: list[int] | None = None,
    burst_count: int = 0,
    drain_per_ramp_tick: int = 0,
    drain_step_seconds: float = 0.05,
    extra_raw_factory: Callable[[int], dict[str, Any] | None] | None = None,
    strict_verify: bool = True,
) -> RampAndBurstReport:
    """Execute adjustable ramp stages + burst spike with stop limits, then stop producers & drain."""
    seq = 0
    ticks = 0
    consecutive_bp = 0
    stopped_by_limit: str | None = None
    backpressured_events: list[dict[str, Any]] = []

    def _emit_one() -> bool:
        nonlocal seq, consecutive_bp, stopped_by_limit
        if (
            stack.limits.max_total_submitted is not None
            and stack.total_submitted >= stack.limits.max_total_submitted
        ):
            stopped_by_limit = "max_total_submitted"
            return False
        seq += 1
        tenant_id = tenants[(seq - 1) % len(tenants)]
        device_id = devices[(seq - 1) % len(devices)]
        source_name, source_id = sources[(seq - 1) % len(sources)]
        observed_at = stack.clock.iso()
        stack.clock.advance(0.001)
        ingested_at = stack.clock.iso()
        extra_raw = extra_raw_factory(seq) if extra_raw_factory is not None else None
        env = make_synthetic_envelope(
            source=source_name,
            source_id=source_id,
            device_id=device_id,
            sequence=seq,
            observed_at=observed_at,
            ingested_at=ingested_at,
            extra_raw=extra_raw,
        )
        res = stack.submit_event(tenant_id=tenant_id, source=source_name, envelope=env)
        if res.status == "backpressure":
            consecutive_bp += 1
            backpressured_events.append(
                {
                    "tenant_id": tenant_id,
                    "source": source_name,
                    "envelope": env,
                    "reason": res.reason,
                    "retry_after_seconds": res.retry_after_seconds,
                }
            )
            if (
                stack.limits.stop_on_consecutive_backpressure is not None
                and consecutive_bp >= stack.limits.stop_on_consecutive_backpressure
            ):
                stopped_by_limit = "stop_on_consecutive_backpressure"
                return False
        else:
            consecutive_bp = 0
        return True

    for stage_count in ramp_stages or []:
        if stack.limits.max_ticks is not None and ticks >= stack.limits.max_ticks:
            stopped_by_limit = "max_ticks"
            break
        ticks += 1
        for _ in range(stage_count):
            if not _emit_one():
                break
        if stopped_by_limit is not None:
            break
        for _ in range(drain_per_ramp_tick):
            if not stack.drain_one(drain_step_seconds=drain_step_seconds):
                break
        stack.clock.advance(0.1)

    if stopped_by_limit is None and burst_count > 0:
        if stack.limits.max_ticks is not None and ticks >= stack.limits.max_ticks:
            stopped_by_limit = "max_ticks"
        else:
            ticks += 1
            for _ in range(burst_count):
                if not _emit_one():
                    break

    high_water = stack.high_water_metrics()
    recovery = stack.stop_producers_and_drain(drain_step_seconds=drain_step_seconds)
    if strict_verify:
        stack.verify_recovery_and_exact_once(recovery)

    validation_errors = tuple(stack.exporter.validate())
    if strict_verify and validation_errors:
        raise IntegrityInvariantError(
            "metrics_validation_failed",
            "; ".join(validation_errors),
        )

    return RampAndBurstReport(
        high_water=high_water,
        recovery=recovery,
        stopped_by_limit=stopped_by_limit,
        backpressured_events=tuple(backpressured_events),
        acknowledged_ids=tuple(stack.acknowledged_ids()),
        final_stored_ids=tuple(stack.final_stored_ids()),
        exporter_validation_errors=validation_errors,
    )
