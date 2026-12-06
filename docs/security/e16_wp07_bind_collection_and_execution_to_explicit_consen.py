"""Explicit consent enforcement contract for passive discovery vs. workload execution.

Implements UAD-E16-WP07-T01 (#1209), UAD-E16-WP07-T01-ST01 (#1227), and
UAD-E16-WP07-T01-ST02 (#1228). Standard library only (Python >= 3.12), 100%
offline, synthetic-fixture compatible.

Invariants enforced (all fail closed):
  1. Passive BOINC and Folding@home discovery never starts workloads and never
     invokes the execution boundary (call count stays zero).
  2. Consent records, dispatch decisions, and stop directives belong solely to
     ``user_data``; ``hardware_catalog`` and ``software_catalog`` are rejected.
  3. ``passive_discovery`` and ``compute_participation`` are independently
     versioned per ``(tenant_id, device_id, capability)``. Discovery opt-in
     never authorizes compute execution.
  4. Execution remains denied for missing, pending, revoked, stale (expired or
     superseded policy notice), or resource-incomplete/out-of-bounds permission.
  5. Tenant isolation keys strictly on ``(tenant_id, device_id)``: identical
     ``device_name`` values across tenants never bridge consent or evidence.
  6. Dispatch re-verifies current consent immediately before admitting a queued
     task; revocation blocks dispatch (zero calls) and triggers a deterministic
     stop directive for already-accepted work while retaining audit history.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Mapping

CONTRACT_VERSION = "1.0.0"

CAPABILITY_PASSIVE_DISCOVERY = "passive_discovery"
CAPABILITY_COMPUTE_PARTICIPATION = "compute_participation"
DECLARED_CAPABILITIES = frozenset(
    {CAPABILITY_PASSIVE_DISCOVERY, CAPABILITY_COMPUTE_PARTICIPATION}
)

SOURCE_BOINC = "boinc"
SOURCE_FAH = "foldingathome"
DECLARED_SOURCES = frozenset({SOURCE_BOINC, SOURCE_FAH})

PASSIVE_READ_OPERATIONS: dict[str, frozenset[str]] = {
    SOURCE_BOINC: frozenset({"get_host_info", "get_state", "get_cc_status", "get_disk_usage"}),
    SOURCE_FAH: frozenset({"info", "status_snapshot"}),
}

EXECUTION_OPERATIONS: dict[str, frozenset[str]] = {
    SOURCE_BOINC: frozenset({"project_attach", "run_benchmarks", "set_run_mode", "set_gpu_mode", "fetch_work"}),
    SOURCE_FAH: frozenset({"fold_start", "fetch_work_unit", "set_power", "mutate_slot"}),
}

SOURCE_IDS: dict[str, str] = {
    SOURCE_BOINC: "b418a908-a91a-4e19-aea9-6313375a8a53",
    SOURCE_FAH: "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
}

CONSENT_STATES = frozenset({"off", "pending", "active", "revoked", "expired", "stale"})

# Disposition codes (fail-closed)
REASON_CONSENT_ACTIVE = "consent_active"
REASON_EXPLICIT_OPT_IN_ACTIVE = "explicit_opt_in_active"
REASON_MISSING_CONSENT = "missing_consent"
REASON_CONSENT_PENDING = "consent_pending_confirmation"
REASON_REVOKED_CONSENT = "revoked_consent"
REASON_EXPIRED_CONSENT = "expired_consent"
REASON_REVISED_NOTICE = "revised_notice_requires_reconsent"
REASON_NOT_YET_EFFECTIVE = "consent_not_yet_effective"
REASON_SCOPE_MISMATCH = "scope_mismatch"
REASON_SOURCE_NOT_COVERED = "source_not_covered_by_consent"
REASON_NO_INVENTORY_WORK_AUTH = "no_inventory_grant_authorizes_work_execution"
REASON_RESOURCE_LIMITS_INCOMPLETE = "resource_limits_incomplete"
REASON_INVALID_RESOURCE_LIMITS = "invalid_resource_limits"
REASON_RESOURCE_LIMIT_EXCEEDED = "resource_limit_exceeded"
REASON_UNKNOWN_CAPABILITY = "unknown_capability"
REASON_UNVERIFIED_OPERATION = "unverified_operation_rejected"

STOP_ACTION = "graceful_drain_then_abort"
STOP_DEADLINE_SECONDS = 30
STOP_FALLBACK_ACTION = "force_terminate_on_timeout"

USER_DATA_SCHEMA = "user_data"
FORBIDDEN_CATALOG_SCHEMAS = frozenset({"hardware_catalog", "software_catalog"})


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class ResourceLimits:
    """Explicit compute resource bounds required for compute_participation."""

    max_cpu_percent: float | int | None = None
    max_gpu_percent: float | int | None = None
    max_memory_mb: int | None = None
    max_concurrent_tasks: int | None = None
    allow_on_battery: bool | None = None
    max_duration_seconds: int | None = None


def resource_limits_from_dict(data: Mapping[str, Any] | None) -> ResourceLimits | None:
    if data is None:
        return None
    return ResourceLimits(
        max_cpu_percent=data.get("max_cpu_percent"),
        max_gpu_percent=data.get("max_gpu_percent"),
        max_memory_mb=data.get("max_memory_mb"),
        max_concurrent_tasks=data.get("max_concurrent_tasks"),
        allow_on_battery=data.get("allow_on_battery"),
        max_duration_seconds=data.get("max_duration_seconds"),
    )


def validate_resource_limits(limits: ResourceLimits | None) -> tuple[bool, str]:
    """Verify resource limits are complete and within valid safety bounds."""
    if limits is None:
        return False, REASON_RESOURCE_LIMITS_INCOMPLETE
    required = (
        limits.max_cpu_percent,
        limits.max_gpu_percent,
        limits.max_memory_mb,
        limits.max_concurrent_tasks,
        limits.allow_on_battery,
        limits.max_duration_seconds,
    )
    if any(value is None for value in required):
        return False, REASON_RESOURCE_LIMITS_INCOMPLETE
    if not isinstance(limits.allow_on_battery, bool):
        return False, REASON_INVALID_RESOURCE_LIMITS
    if (
        isinstance(limits.max_cpu_percent, bool)
        or not isinstance(limits.max_cpu_percent, (int, float))
        or limits.max_cpu_percent <= 0
        or limits.max_cpu_percent > 100
    ):
        return False, REASON_INVALID_RESOURCE_LIMITS
    if (
        isinstance(limits.max_gpu_percent, bool)
        or not isinstance(limits.max_gpu_percent, (int, float))
        or limits.max_gpu_percent < 0
        or limits.max_gpu_percent > 100
    ):
        return False, REASON_INVALID_RESOURCE_LIMITS
    if (
        isinstance(limits.max_memory_mb, bool)
        or not isinstance(limits.max_memory_mb, int)
        or limits.max_memory_mb <= 0
    ):
        return False, REASON_INVALID_RESOURCE_LIMITS
    if (
        isinstance(limits.max_concurrent_tasks, bool)
        or not isinstance(limits.max_concurrent_tasks, int)
        or limits.max_concurrent_tasks < 1
    ):
        return False, REASON_INVALID_RESOURCE_LIMITS
    if (
        isinstance(limits.max_duration_seconds, bool)
        or not isinstance(limits.max_duration_seconds, int)
        or limits.max_duration_seconds <= 0
    ):
        return False, REASON_INVALID_RESOURCE_LIMITS
    return True, "ok"


def check_requested_resources(
    requested: Mapping[str, Any] | None,
    limits: ResourceLimits,
) -> tuple[bool, str]:
    """Verify a task's requested resources fit inside consented limits."""
    if requested is None:
        return False, REASON_RESOURCE_LIMITS_INCOMPLETE
    required_keys = (
        "cpu_percent",
        "gpu_percent",
        "memory_mb",
        "duration_seconds",
        "on_battery",
    )
    if any(requested.get(k) is None for k in required_keys):
        return False, REASON_RESOURCE_LIMITS_INCOMPLETE
    cpu = requested["cpu_percent"]
    gpu = requested["gpu_percent"]
    mem = requested["memory_mb"]
    dur = requested["duration_seconds"]
    on_battery = requested["on_battery"]
    if (
        isinstance(cpu, bool)
        or isinstance(gpu, bool)
        or isinstance(mem, bool)
        or isinstance(dur, bool)
        or not isinstance(on_battery, bool)
    ):
        return False, REASON_INVALID_RESOURCE_LIMITS
    if cpu <= 0 or gpu < 0 or mem <= 0 or dur <= 0:
        return False, REASON_INVALID_RESOURCE_LIMITS
    assert limits.max_cpu_percent is not None
    assert limits.max_gpu_percent is not None
    assert limits.max_memory_mb is not None
    assert limits.max_duration_seconds is not None
    if (
        cpu > limits.max_cpu_percent
        or gpu > limits.max_gpu_percent
        or mem > limits.max_memory_mb
        or dur > limits.max_duration_seconds
        or (on_battery and not limits.allow_on_battery)
    ):
        return False, REASON_RESOURCE_LIMIT_EXCEEDED
    return True, "ok"


@dataclass(frozen=True)
class ConsentRecord:
    """Versioned, tenant/device/capability-scoped consent record stored in user_data."""

    consent_id: str
    schema_version: str
    tenant_id: str
    device_id: str | None
    device_name: str | None
    actor: str
    capability: str
    consent_version: int
    source_families: tuple[str, ...]
    policy_version: str
    state: str
    effective_at: str
    expires_at: str | None = None
    revoked_at: str | None = None
    revoked_by: str | None = None
    resource_limits: ResourceLimits | None = None
    supersedes_consent_id: str | None = None
    storage_schema: str = USER_DATA_SCHEMA


def consent_record_from_dict(data: Mapping[str, Any]) -> ConsentRecord:
    storage_schema = data.get("storage_schema", USER_DATA_SCHEMA)
    if storage_schema != USER_DATA_SCHEMA:
        raise ValueError(f"consent records belong only in user_data, got {storage_schema!r}")
    return ConsentRecord(
        consent_id=str(data["consent_id"]),
        schema_version=str(data["schema_version"]),
        tenant_id=str(data["tenant_id"]),
        device_id=data.get("device_id"),
        device_name=data.get("device_name"),
        actor=str(data["actor"]),
        capability=str(data["capability"]),
        consent_version=int(data["consent_version"]),
        source_families=tuple(data["source_families"]),
        policy_version=str(data["policy_version"]),
        state=str(data["state"]),
        effective_at=str(data["effective_at"]),
        expires_at=data.get("expires_at"),
        revoked_at=data.get("revoked_at"),
        revoked_by=data.get("revoked_by"),
        resource_limits=resource_limits_from_dict(data.get("resource_limits")),
        supersedes_consent_id=data.get("supersedes_consent_id"),
        storage_schema=storage_schema,
    )


@dataclass(frozen=True)
class ConsentEvent:
    """Immutable append-only audit event stored in user_data.consent_events."""

    event_id: str
    consent_id: str
    tenant_id: str
    device_id: str | None
    capability: str
    consent_version: int
    action: str
    actor: str
    occurred_at: str
    policy_version: str
    reason: str
    storage_schema: str = USER_DATA_SCHEMA


@dataclass(frozen=True)
class EvaluationResult:
    """Fail-closed consent evaluation result with tenant-scoped evidence."""

    decision: str  # "allowed" | "denied"
    reason: str
    capability: str
    effective_state: str
    authorizes_work_execution: bool
    evidence: dict[str, Any]


@dataclass(frozen=True)
class DiscoveryObservation:
    """Passive discovery record preserving source lineage and explicit unknowns."""

    observation_id: str
    tenant_id: str
    device_id: str
    source_id: str
    source_record_id: str
    source_family: str
    operation: str
    observed_at: str
    ingested_at: str
    collector_version: str
    schema_version: str
    catalog_id: None
    match_confidence: None
    quality: dict[str, Any]
    storage_schema: str = USER_DATA_SCHEMA


@dataclass(frozen=True)
class WorkloadTask:
    """Queued compute task waiting for dispatch-time consent verification."""

    task_id: str
    tenant_id: str
    device_id: str
    source_family: str
    operation: str
    policy_version: str
    requested_resources: dict[str, Any]
    queued_at: str
    device_name: str | None = None


@dataclass(frozen=True)
class DispatchDecisionRecord:
    """Immutable dispatch admission audit record stored in user_data."""

    decision_id: str
    task_id: str
    tenant_id: str
    device_id: str
    capability: str
    decision: str
    reason: str
    dispatched: bool
    checked_at: str
    consent_id: str | None
    consent_version: int | None
    policy_version: str
    storage_schema: str = USER_DATA_SCHEMA


@dataclass(frozen=True)
class StopDirective:
    """Policy-defined stop directive for accepted work when consent ends."""

    directive_id: str
    task_id: str
    tenant_id: str
    device_id: str
    trigger_reason: str
    action: str
    stop_deadline_seconds: int
    fallback_action: str
    forbid_new_checkpoint_or_work_fetch: bool
    issued_at: str
    status: str
    storage_schema: str = USER_DATA_SCHEMA


class FakeExecutionBoundary:
    """Inert fake execution boundary for offline verification.

    Tracks execute() and stop() invocations without touching OS processes,
    network sockets, or real BOINC/Folding@home clients.
    """

    def __init__(self) -> None:
        self.execute_calls: list[dict[str, Any]] = []
        self.stop_calls: list[dict[str, Any]] = []

    @property
    def call_count(self) -> int:
        return len(self.execute_calls)

    def execute(
        self,
        task: WorkloadTask,
        limits: ResourceLimits,
        consent: ConsentRecord,
    ) -> dict[str, Any]:
        call = {
            "task_id": task.task_id,
            "tenant_id": task.tenant_id,
            "device_id": task.device_id,
            "source_family": task.source_family,
            "operation": task.operation,
            "consent_id": consent.consent_id,
            "consent_version": consent.consent_version,
            "limits": asdict(limits),
        }
        self.execute_calls.append(call)
        return {"accepted": True, "task_id": task.task_id}

    def stop(self, directive: StopDirective) -> dict[str, Any]:
        call = {
            "directive_id": directive.directive_id,
            "task_id": directive.task_id,
            "tenant_id": directive.tenant_id,
            "device_id": directive.device_id,
            "action": directive.action,
            "stop_deadline_seconds": directive.stop_deadline_seconds,
            "fallback_action": directive.fallback_action,
            "forbid_new_checkpoint_or_work_fetch": directive.forbid_new_checkpoint_or_work_fetch,
        }
        self.stop_calls.append(call)
        return {"stopped": True, "task_id": directive.task_id}


class UserDataConsentStore:
    """Append-only, tenant-scoped consent store residing strictly in user_data.

    Exposes no delete or remove operation; revocation appends a revocation
    event and marks the record revoked while preserving the full audit trail.
    """

    def __init__(self, records: list[ConsentRecord] | None = None) -> None:
        self._records: dict[str, ConsentRecord] = {}
        self._events: list[ConsentEvent] = []
        self._decision_records: list[DispatchDecisionRecord] = []
        self._stop_directives: list[StopDirective] = []
        self._seq = 0
        for rec in records or []:
            self.add_record(rec)

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq:04d}"

    def _next_consent_version(
        self, tenant_id: str, device_id: str | None, capability: str
    ) -> int:
        versions = [
            r.consent_version
            for r in self._records.values()
            if r.tenant_id == tenant_id
            and r.device_id == device_id
            and r.capability == capability
        ]
        return (max(versions) + 1) if versions else 1

    def add_record(self, record: ConsentRecord) -> None:
        if record.storage_schema != USER_DATA_SCHEMA:
            raise ValueError(
                f"consent records must stay in {USER_DATA_SCHEMA}, got {record.storage_schema}"
            )
        if record.capability not in DECLARED_CAPABILITIES:
            raise ValueError(f"unknown capability: {record.capability}")
        if record.consent_id in self._records:
            raise ValueError(f"duplicate consent_id: {record.consent_id}")
        self._records[record.consent_id] = record
        self._events.append(
            ConsentEvent(
                event_id=self._next_id("evt"),
                consent_id=record.consent_id,
                tenant_id=record.tenant_id,
                device_id=record.device_id,
                capability=record.capability,
                consent_version=record.consent_version,
                action=f"loaded_{record.state}",
                actor=record.actor,
                occurred_at=record.revoked_at or record.effective_at,
                policy_version=record.policy_version,
                reason=f"initial_state_{record.state}",
            )
        )

    def request_opt_in(
        self,
        *,
        consent_id: str,
        tenant_id: str,
        device_id: str | None,
        device_name: str | None,
        actor: str,
        capability: str,
        source_families: tuple[str, ...],
        policy_version: str,
        requested_at: str,
        expires_at: str | None = None,
        resource_limits: ResourceLimits | None = None,
        supersedes_consent_id: str | None = None,
    ) -> ConsentRecord:
        """Create a pending opt-in record with an independent capability version."""
        if capability not in DECLARED_CAPABILITIES:
            raise ValueError(f"unknown capability: {capability}")
        if consent_id in self._records:
            raise ValueError(f"duplicate consent_id: {consent_id}")
        version = self._next_consent_version(tenant_id, device_id, capability)
        record = ConsentRecord(
            consent_id=consent_id,
            schema_version=CONTRACT_VERSION,
            tenant_id=tenant_id,
            device_id=device_id,
            device_name=device_name,
            actor=actor,
            capability=capability,
            consent_version=version,
            source_families=source_families,
            policy_version=policy_version,
            state="pending",
            effective_at=requested_at,
            expires_at=expires_at,
            resource_limits=resource_limits,
            supersedes_consent_id=supersedes_consent_id,
        )
        self._records[consent_id] = record
        self._events.append(
            ConsentEvent(
                event_id=self._next_id("evt"),
                consent_id=consent_id,
                tenant_id=tenant_id,
                device_id=device_id,
                capability=capability,
                consent_version=version,
                action="requested",
                actor=actor,
                occurred_at=requested_at,
                policy_version=policy_version,
                reason="opt_in_requested",
            )
        )
        return record

    def confirm_opt_in(
        self,
        consent_id: str,
        actor: str,
        effective_at: str,
    ) -> ConsentRecord:
        """Confirm a pending opt-in. Fails on actor mismatch or non-pending state."""
        current = self._records.get(consent_id)
        if current is None:
            raise KeyError(consent_id)
        if current.state != "pending":
            raise ValueError(f"cannot confirm consent in state {current.state!r}")
        if current.actor != actor:
            raise PermissionError("actor mismatch on opt-in confirmation")
        updated = ConsentRecord(
            consent_id=current.consent_id,
            schema_version=current.schema_version,
            tenant_id=current.tenant_id,
            device_id=current.device_id,
            device_name=current.device_name,
            actor=current.actor,
            capability=current.capability,
            consent_version=current.consent_version,
            source_families=current.source_families,
            policy_version=current.policy_version,
            state="active",
            effective_at=effective_at,
            expires_at=current.expires_at,
            revoked_at=None,
            revoked_by=None,
            resource_limits=current.resource_limits,
            supersedes_consent_id=current.supersedes_consent_id,
            storage_schema=current.storage_schema,
        )
        self._records[consent_id] = updated
        self._events.append(
            ConsentEvent(
                event_id=self._next_id("evt"),
                consent_id=consent_id,
                tenant_id=updated.tenant_id,
                device_id=updated.device_id,
                capability=updated.capability,
                consent_version=updated.consent_version,
                action="confirmed",
                actor=actor,
                occurred_at=effective_at,
                policy_version=updated.policy_version,
                reason="opt_in_confirmed",
            )
        )
        return updated

    def revoke(
        self,
        consent_id: str,
        actor: str,
        revoked_at: str,
        reason: str = "explicit_revocation",
    ) -> ConsentRecord:
        """Explicitly revoke consent while retaining the historical record."""
        current = self._records.get(consent_id)
        if current is None:
            raise KeyError(consent_id)
        updated = ConsentRecord(
            consent_id=current.consent_id,
            schema_version=current.schema_version,
            tenant_id=current.tenant_id,
            device_id=current.device_id,
            device_name=current.device_name,
            actor=current.actor,
            capability=current.capability,
            consent_version=current.consent_version,
            source_families=current.source_families,
            policy_version=current.policy_version,
            state="revoked",
            effective_at=current.effective_at,
            expires_at=current.expires_at,
            revoked_at=revoked_at,
            revoked_by=actor,
            resource_limits=current.resource_limits,
            supersedes_consent_id=current.supersedes_consent_id,
            storage_schema=current.storage_schema,
        )
        self._records[consent_id] = updated
        self._events.append(
            ConsentEvent(
                event_id=self._next_id("evt"),
                consent_id=consent_id,
                tenant_id=updated.tenant_id,
                device_id=updated.device_id,
                capability=updated.capability,
                consent_version=updated.consent_version,
                action="revoked",
                actor=actor,
                occurred_at=revoked_at,
                policy_version=updated.policy_version,
                reason=reason,
            )
        )
        return updated

    def mark_expired(self, consent_id: str, at: str) -> ConsentRecord:
        current = self._records.get(consent_id)
        if current is None:
            raise KeyError(consent_id)
        updated = ConsentRecord(
            consent_id=current.consent_id,
            schema_version=current.schema_version,
            tenant_id=current.tenant_id,
            device_id=current.device_id,
            device_name=current.device_name,
            actor=current.actor,
            capability=current.capability,
            consent_version=current.consent_version,
            source_families=current.source_families,
            policy_version=current.policy_version,
            state="expired",
            effective_at=current.effective_at,
            expires_at=current.expires_at or at,
            revoked_at=current.revoked_at,
            revoked_by=current.revoked_by,
            resource_limits=current.resource_limits,
            supersedes_consent_id=current.supersedes_consent_id,
            storage_schema=current.storage_schema,
        )
        self._records[consent_id] = updated
        self._events.append(
            ConsentEvent(
                event_id=self._next_id("evt"),
                consent_id=consent_id,
                tenant_id=updated.tenant_id,
                device_id=updated.device_id,
                capability=updated.capability,
                consent_version=updated.consent_version,
                action="marked_expired",
                actor="system",
                occurred_at=at,
                policy_version=updated.policy_version,
                reason="ttl_elapsed",
            )
        )
        return updated

    def record_decision(self, decision: DispatchDecisionRecord) -> None:
        if decision.storage_schema != USER_DATA_SCHEMA:
            raise ValueError("decision records belong only in user_data")
        self._decision_records.append(decision)

    def record_stop_directive(self, directive: StopDirective) -> None:
        if directive.storage_schema != USER_DATA_SCHEMA:
            raise ValueError("stop directives belong only in user_data")
        self._stop_directives.append(directive)

    def history(self, consent_id: str) -> ConsentRecord | None:
        return self._records.get(consent_id)

    def events(self, tenant_id: str | None = None) -> tuple[ConsentEvent, ...]:
        if tenant_id is None:
            return tuple(self._events)
        return tuple(e for e in self._events if e.tenant_id == tenant_id)

    def decision_records(self, tenant_id: str | None = None) -> tuple[DispatchDecisionRecord, ...]:
        if tenant_id is None:
            return tuple(self._decision_records)
        return tuple(d for d in self._decision_records if d.tenant_id == tenant_id)

    def stop_directives(self, tenant_id: str | None = None) -> tuple[StopDirective, ...]:
        if tenant_id is None:
            return tuple(self._stop_directives)
        return tuple(s for s in self._stop_directives if s.tenant_id == tenant_id)

    def active_capability_records(
        self, tenant_id: str, device_id: str, capability: str
    ) -> list[ConsentRecord]:
        return [
            r
            for r in self._records.values()
            if r.tenant_id == tenant_id
            and r.device_id == device_id
            and r.capability == capability
            and r.state in ("pending", "active")
        ]

    def evaluate(
        self,
        *,
        tenant_id: str,
        device_id: str | None,
        capability: str,
        source_family: str,
        policy_version: str,
        at: str,
        requested_resources: Mapping[str, Any] | None = None,
    ) -> EvaluationResult:
        """Evaluate consent fail-closed for one capability and source."""
        if capability not in DECLARED_CAPABILITIES:
            return self._deny(
                capability=capability,
                reason=REASON_UNKNOWN_CAPABILITY,
                effective_state="off",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[],
            )
        if source_family not in DECLARED_SOURCES:
            return self._deny(
                capability=capability,
                reason=REASON_SOURCE_NOT_COVERED,
                effective_state="off",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[],
            )

        instant = _parse_timestamp(at)

        # Strict tenant scoping: foreign-tenant grants never become candidates.
        tenant_records = [
            r for r in self._records.values() if r.tenant_id == tenant_id
        ]
        cap_records = [r for r in tenant_records if r.capability == capability]
        device_records = [
            r
            for r in cap_records
            if (r.device_id == device_id)
            or (capability == CAPABILITY_PASSIVE_DISCOVERY and r.device_id is None)
        ]

        if capability == CAPABILITY_COMPUTE_PARTICIPATION and not device_records:
            passive_covering = [
                r
                for r in tenant_records
                if r.capability == CAPABILITY_PASSIVE_DISCOVERY
                and (r.device_id == device_id or r.device_id is None)
                and source_family in r.source_families
                and self._is_temporally_active(r, instant)
            ]
            if passive_covering:
                return self._deny(
                    capability=capability,
                    reason=REASON_NO_INVENTORY_WORK_AUTH,
                    effective_state="off",
                    tenant_id=tenant_id,
                    device_id=device_id,
                    policy_version=policy_version,
                    records=passive_covering,
                )
            if cap_records:
                return self._deny(
                    capability=capability,
                    reason=REASON_SCOPE_MISMATCH,
                    effective_state="off",
                    tenant_id=tenant_id,
                    device_id=device_id,
                    policy_version=policy_version,
                    records=cap_records,
                )
            return self._deny(
                capability=capability,
                reason=REASON_MISSING_CONSENT,
                effective_state="off",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[],
            )

        if not cap_records:
            return self._deny(
                capability=capability,
                reason=REASON_MISSING_CONSENT,
                effective_state="off",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[],
            )
        if not device_records:
            return self._deny(
                capability=capability,
                reason=REASON_SCOPE_MISMATCH,
                effective_state="off",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=cap_records,
            )

        source_records = [
            r for r in device_records if source_family in r.source_families
        ]
        if not source_records:
            return self._deny(
                capability=capability,
                reason=REASON_SOURCE_NOT_COVERED,
                effective_state="off",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=device_records,
            )

        # Evaluate the highest independently versioned record for this scope.
        latest = max(source_records, key=lambda r: r.consent_version)

        # Revocation wins boundary races (at >= revoked_at -> denied).
        if latest.state == "revoked" or (
            latest.revoked_at is not None and instant >= _parse_timestamp(latest.revoked_at)
        ):
            return self._deny(
                capability=capability,
                reason=REASON_REVOKED_CONSENT,
                effective_state="revoked",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[latest],
            )
        if latest.state == "pending":
            return self._deny(
                capability=capability,
                reason=REASON_CONSENT_PENDING,
                effective_state="pending",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[latest],
            )
        if latest.policy_version != policy_version:
            return self._deny(
                capability=capability,
                reason=REASON_REVISED_NOTICE,
                effective_state="stale",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[latest],
            )
        if latest.state == "expired" or (
            latest.expires_at is not None and instant >= _parse_timestamp(latest.expires_at)
        ):
            return self._deny(
                capability=capability,
                reason=REASON_EXPIRED_CONSENT,
                effective_state="expired",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[latest],
            )
        if instant < _parse_timestamp(latest.effective_at):
            return self._deny(
                capability=capability,
                reason=REASON_NOT_YET_EFFECTIVE,
                effective_state="pending",
                tenant_id=tenant_id,
                device_id=device_id,
                policy_version=policy_version,
                records=[latest],
            )

        if capability == CAPABILITY_COMPUTE_PARTICIPATION:
            valid_limits, limit_reason = validate_resource_limits(latest.resource_limits)
            if not valid_limits:
                return self._deny(
                    capability=capability,
                    reason=limit_reason,
                    effective_state="active",
                    tenant_id=tenant_id,
                    device_id=device_id,
                    policy_version=policy_version,
                    records=[latest],
                )
            assert latest.resource_limits is not None
            if requested_resources is not None:
                within_bounds, bound_reason = check_requested_resources(
                    requested_resources, latest.resource_limits
                )
                if not within_bounds:
                    return self._deny(
                        capability=capability,
                        reason=bound_reason,
                        effective_state="active",
                        tenant_id=tenant_id,
                        device_id=device_id,
                        policy_version=policy_version,
                        records=[latest],
                    )
            return EvaluationResult(
                decision="allowed",
                reason=REASON_EXPLICIT_OPT_IN_ACTIVE,
                capability=capability,
                effective_state="active",
                authorizes_work_execution=True,
                evidence=self._evidence(tenant_id, device_id, policy_version, [latest]),
            )

        return EvaluationResult(
            decision="allowed",
            reason=REASON_CONSENT_ACTIVE,
            capability=capability,
            effective_state="active",
            authorizes_work_execution=False,
            evidence=self._evidence(tenant_id, device_id, policy_version, [latest]),
        )

    @staticmethod
    def _is_temporally_active(record: ConsentRecord, instant: datetime) -> bool:
        if record.state != "active":
            return False
        if instant < _parse_timestamp(record.effective_at):
            return False
        if record.revoked_at is not None and instant >= _parse_timestamp(record.revoked_at):
            return False
        if record.expires_at is not None and instant >= _parse_timestamp(record.expires_at):
            return False
        return True

    def _deny(
        self,
        *,
        capability: str,
        reason: str,
        effective_state: str,
        tenant_id: str,
        device_id: str | None,
        policy_version: str,
        records: list[ConsentRecord],
    ) -> EvaluationResult:
        return EvaluationResult(
            decision="denied",
            reason=reason,
            capability=capability,
            effective_state=effective_state,
            authorizes_work_execution=False,
            evidence=self._evidence(tenant_id, device_id, policy_version, records),
        )

    @staticmethod
    def _evidence(
        tenant_id: str,
        device_id: str | None,
        policy_version: str,
        records: list[ConsentRecord],
    ) -> dict[str, Any]:
        return {
            "storage_schema": USER_DATA_SCHEMA,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "policy_version": policy_version,
            "matching_consent_ids": [r.consent_id for r in records],
            "consent_versions": {r.consent_id: r.consent_version for r in records},
            "history_retained": bool(records),
        }

    def to_snapshot(self) -> dict[str, Any]:
        """Serialize user_data consent state for simulated restart persistence."""
        return {
            "storage_schema": USER_DATA_SCHEMA,
            "seq": self._seq,
            "records": [asdict(r) for r in self._records.values()],
            "events": [asdict(e) for e in self._events],
            "decision_records": [asdict(d) for d in self._decision_records],
            "stop_directives": [asdict(s) for s in self._stop_directives],
        }

    @classmethod
    def from_snapshot(cls, snapshot: Mapping[str, Any]) -> UserDataConsentStore:
        """Restore user_data consent state across a simulated restart."""
        if snapshot.get("storage_schema") != USER_DATA_SCHEMA:
            raise ValueError("snapshot must originate from user_data")
        store = cls()
        store._seq = int(snapshot.get("seq", 0))
        for raw_rec in snapshot.get("records", []):
            rec = consent_record_from_dict(raw_rec)
            store._records[rec.consent_id] = rec
        store._events = [ConsentEvent(**e) for e in snapshot.get("events", [])]
        store._decision_records = [
            DispatchDecisionRecord(**d) for d in snapshot.get("decision_records", [])
        ]
        store._stop_directives = [
            StopDirective(**s) for s in snapshot.get("stop_directives", [])
        ]
        return store


class ConsentEnforcedCoordinator:
    """Separates passive discovery from consented workload dispatch."""

    def __init__(
        self,
        store: UserDataConsentStore,
        execution_boundary: FakeExecutionBoundary,
        collector_version: str = "1.0.0",
    ) -> None:
        self.store = store
        self.execution_boundary = execution_boundary
        self.collector_version = collector_version
        self._pending_queue: list[WorkloadTask] = []
        self._accepted_tasks: dict[str, WorkloadTask] = {}
        self._seq = 0

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq:04d}"

    def run_passive_discovery(
        self,
        *,
        tenant_id: str,
        device_id: str,
        source_family: str,
        operation: str,
        policy_version: str,
        at: str,
        source_record_id: str = "synthetic-discovery-record-01",
    ) -> tuple[EvaluationResult, DiscoveryObservation | None]:
        """Run a read-only discovery probe. Never invokes execution_boundary."""
        allowed_ops = PASSIVE_READ_OPERATIONS.get(source_family, frozenset())
        if operation not in allowed_ops:
            result = EvaluationResult(
                decision="denied",
                reason=REASON_UNVERIFIED_OPERATION,
                capability=CAPABILITY_PASSIVE_DISCOVERY,
                effective_state="blocked",
                authorizes_work_execution=False,
                evidence={
                    "storage_schema": USER_DATA_SCHEMA,
                    "tenant_id": tenant_id,
                    "device_id": device_id,
                    "policy_version": policy_version,
                    "matching_consent_ids": [],
                    "consent_versions": {},
                    "history_retained": False,
                },
            )
            return result, None

        evaluation = self.store.evaluate(
            tenant_id=tenant_id,
            device_id=device_id,
            capability=CAPABILITY_PASSIVE_DISCOVERY,
            source_family=source_family,
            policy_version=policy_version,
            at=at,
        )
        if evaluation.decision != "allowed":
            return evaluation, None

        observation = DiscoveryObservation(
            observation_id=self._next_id("obs"),
            tenant_id=tenant_id,
            device_id=device_id,
            source_id=SOURCE_IDS[source_family],
            source_record_id=source_record_id,
            source_family=source_family,
            operation=operation,
            observed_at=at,
            ingested_at=at,
            collector_version=self.collector_version,
            schema_version=CONTRACT_VERSION,
            catalog_id=None,
            match_confidence=None,
            quality={
                "state": "partial",
                "unverified_fields": ["catalog_match", "physical_revision"],
            },
        )
        return evaluation, observation

    def enqueue_workload(self, task: WorkloadTask) -> None:
        """Queue a workload request without invoking execution_boundary."""
        self._pending_queue.append(task)

    def pending_task_ids(self) -> list[str]:
        return [t.task_id for t in self._pending_queue]

    def accepted_task_ids(self) -> list[str]:
        return list(self._accepted_tasks)

    def dispatch_pending(self, at: str) -> list[DispatchDecisionRecord]:
        """Re-check current consent immediately before admitting queued tasks."""
        decisions: list[DispatchDecisionRecord] = []
        queue = list(self._pending_queue)
        self._pending_queue.clear()

        for task in queue:
            allowed_exec_ops = EXECUTION_OPERATIONS.get(task.source_family, frozenset())
            if task.operation not in allowed_exec_ops:
                decision = DispatchDecisionRecord(
                    decision_id=self._next_id("dec"),
                    task_id=task.task_id,
                    tenant_id=task.tenant_id,
                    device_id=task.device_id,
                    capability=CAPABILITY_COMPUTE_PARTICIPATION,
                    decision="denied",
                    reason=REASON_UNVERIFIED_OPERATION,
                    dispatched=False,
                    checked_at=at,
                    consent_id=None,
                    consent_version=None,
                    policy_version=task.policy_version,
                )
                self.store.record_decision(decision)
                decisions.append(decision)
                continue

            evaluation = self.store.evaluate(
                tenant_id=task.tenant_id,
                device_id=task.device_id,
                capability=CAPABILITY_COMPUTE_PARTICIPATION,
                source_family=task.source_family,
                policy_version=task.policy_version,
                at=at,
                requested_resources=task.requested_resources,
            )
            matching_ids = evaluation.evidence["matching_consent_ids"]
            consent_id = matching_ids[0] if matching_ids else None
            consent_version = (
                evaluation.evidence["consent_versions"].get(consent_id)
                if consent_id is not None
                else None
            )

            if evaluation.decision == "allowed" and evaluation.authorizes_work_execution:
                assert consent_id is not None
                consent = self.store.history(consent_id)
                assert consent is not None and consent.resource_limits is not None
                self.execution_boundary.execute(task, consent.resource_limits, consent)
                self._accepted_tasks[task.task_id] = task
                decision = DispatchDecisionRecord(
                    decision_id=self._next_id("dec"),
                    task_id=task.task_id,
                    tenant_id=task.tenant_id,
                    device_id=task.device_id,
                    capability=CAPABILITY_COMPUTE_PARTICIPATION,
                    decision="allowed",
                    reason=evaluation.reason,
                    dispatched=True,
                    checked_at=at,
                    consent_id=consent_id,
                    consent_version=consent_version,
                    policy_version=task.policy_version,
                )
            else:
                decision = DispatchDecisionRecord(
                    decision_id=self._next_id("dec"),
                    task_id=task.task_id,
                    tenant_id=task.tenant_id,
                    device_id=task.device_id,
                    capability=CAPABILITY_COMPUTE_PARTICIPATION,
                    decision="denied",
                    reason=evaluation.reason,
                    dispatched=False,
                    checked_at=at,
                    consent_id=consent_id,
                    consent_version=consent_version,
                    policy_version=task.policy_version,
                )
            self.store.record_decision(decision)
            decisions.append(decision)
        return decisions

    def reconcile_on_revocation(
        self,
        *,
        tenant_id: str,
        device_id: str,
        actor: str,
        revoked_at: str,
        reason: str = "explicit_revocation",
    ) -> list[StopDirective]:
        """Revoke compute_participation and stop accepted work without touching discovery."""
        active_compute = self.store.active_capability_records(
            tenant_id, device_id, CAPABILITY_COMPUTE_PARTICIPATION
        )
        for rec in active_compute:
            self.store.revoke(rec.consent_id, actor, revoked_at, reason=reason)

        # Cancel pending items for this scope immediately and record denial.
        remaining_queue: list[WorkloadTask] = []
        for task in self._pending_queue:
            if task.tenant_id == tenant_id and task.device_id == device_id:
                decision = DispatchDecisionRecord(
                    decision_id=self._next_id("dec"),
                    task_id=task.task_id,
                    tenant_id=task.tenant_id,
                    device_id=task.device_id,
                    capability=CAPABILITY_COMPUTE_PARTICIPATION,
                    decision="denied",
                    reason=REASON_REVOKED_CONSENT,
                    dispatched=False,
                    checked_at=revoked_at,
                    consent_id=active_compute[0].consent_id if active_compute else None,
                    consent_version=active_compute[0].consent_version if active_compute else None,
                    policy_version=task.policy_version,
                )
                self.store.record_decision(decision)
            else:
                remaining_queue.append(task)
        self._pending_queue = remaining_queue

        # Emit policy-defined stop directives for already-accepted work.
        directives: list[StopDirective] = []
        to_stop = [
            tid
            for tid, task in self._accepted_tasks.items()
            if task.tenant_id == tenant_id and task.device_id == device_id
        ]
        for tid in to_stop:
            task = self._accepted_tasks.pop(tid)
            directive = StopDirective(
                directive_id=self._next_id("stop"),
                task_id=task.task_id,
                tenant_id=task.tenant_id,
                device_id=task.device_id,
                trigger_reason=REASON_REVOKED_CONSENT,
                action=STOP_ACTION,
                stop_deadline_seconds=STOP_DEADLINE_SECONDS,
                fallback_action=STOP_FALLBACK_ACTION,
                forbid_new_checkpoint_or_work_fetch=True,
                issued_at=revoked_at,
                status="stopped",
            )
            self.execution_boundary.stop(directive)
            self.store.record_stop_directive(directive)
            directives.append(directive)
        return directives


def load_fixture(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
