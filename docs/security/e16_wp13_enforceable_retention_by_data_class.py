"""Enforceable retention by data class, clocks, holds, reprocessing, and safe expiry jobs (#1215).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP13-T01 (#1215): Data-class retention policies, ownership, clocks,
    holds, reprocessing, and backup restore reconciliation across user_data,
    hardware_catalog, and software_catalog.
  - UAD-E16-WP13-T01-ST01 (#1239): Dual-timestamp preservation (observed_at,
    ingested_at), explicit expiry clock per data class, no silent retention
    extension on late ingestion, and fail-closed handling of at-boundary, late,
    and future-dated inputs.
  - UAD-E16-WP13-T01-ST02 (#1240): Safe expiry jobs with repeatable cutoff_at,
    deterministic keyset batch progression, mid-scan restart/resume across
    multiple tenants, idempotent reruns (zero additional row changes), and
    preservation of active holds and independent catalog facts.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
import re
from typing import Any
import uuid

TOMBSTONE_NAMESPACE = uuid.UUID("5b0f7c1e-9a52-4c1e-8d43-e16130001215")
FORBIDDEN_CATALOG_FIELDS = frozenset(
    {
        "device_id",
        "unit_serial",
        "serial_number",
        "tenant_id",
        "user_id",
        "raw_value",
    }
)


class DataClass(str, Enum):
    RAW_LINEAGE = "raw_lineage"
    DEVICE_OBSERVATIONS = "device_observations"
    NORMALIZED_CATALOG_REFERENCES = "normalized_catalog_references"
    CATALOG_CURATED = "catalog_curated"
    AUDIT_LOGS = "audit_logs"
    PLATFORM_BACKUPS = "platform_backups"


TENANT_GOVERNED_CLASSES = frozenset(
    {
        DataClass.RAW_LINEAGE,
        DataClass.DEVICE_OBSERVATIONS,
        DataClass.NORMALIZED_CATALOG_REFERENCES,
        DataClass.AUDIT_LOGS,
        DataClass.PLATFORM_BACKUPS,
    }
)
CONSENT_SCOPED_CLASSES = frozenset(
    {
        DataClass.RAW_LINEAGE,
        DataClass.DEVICE_OBSERVATIONS,
        DataClass.NORMALIZED_CATALOG_REFERENCES,
    }
)
TOMBSTONED_CLASSES = frozenset(
    {
        DataClass.RAW_LINEAGE,
        DataClass.DEVICE_OBSERVATIONS,
        DataClass.NORMALIZED_CATALOG_REFERENCES,
        DataClass.PLATFORM_BACKUPS,
    }
)
SOURCE_DERIVED_CLASSES = frozenset(
    {
        DataClass.RAW_LINEAGE,
        DataClass.DEVICE_OBSERVATIONS,
        DataClass.NORMALIZED_CATALOG_REFERENCES,
    }
)


class RetentionAction(str, Enum):
    RETAINED = "retained"
    HELD = "held"
    EXPIRED_TTL = "expired_ttl"
    EXPIRED_CONSENT = "expired_consent"
    EXEMPT_CATALOG_CURATED = "exempt_catalog_curated"
    EXCLUDED_AFTER_CUTOFF = "excluded_after_cutoff"


EXPIRED_ACTIONS = frozenset(
    {RetentionAction.EXPIRED_TTL, RetentionAction.EXPIRED_CONSENT}
)


class RetentionErrorCode(str, Enum):
    INVALID_TIMESTAMP = "invalid_timestamp"
    FUTURE_DATED_TIMESTAMP = "future_dated_timestamp_rejected"
    POLICY_ERROR = "policy_error"
    COLLECTION_BOUNDARY_VIOLATION = "collection_boundary_violation"
    SOURCE_EXPIRED = "source_expired_or_tombstoned"
    CLOCK_REWIND = "clock_rewind_forbidden"
    JOB_CUTOFF_MISMATCH = "job_cutoff_mismatch"
    INVALID_BATCH_SIZE = "invalid_batch_size"


class RetentionError(Exception):
    """Fail-closed retention error with sanitized details."""

    def __init__(self, code: RetentionErrorCode, message: str) -> None:
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.message = message

    def to_sanitized_dict(self) -> dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.message,
            "details": {},
        }


def parse_utc_timestamp(value: datetime | str | None, field_name: str = "timestamp") -> datetime:
    """Parse an ISO-8601 UTC timestamp or aware datetime; fail closed on naive/null."""
    if value is None:
        raise RetentionError(
            RetentionErrorCode.INVALID_TIMESTAMP,
            f"missing required UTC timestamp '{field_name}'",
        )
    if isinstance(value, str):
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise RetentionError(
                RetentionErrorCode.INVALID_TIMESTAMP,
                f"unparseable timestamp for '{field_name}'",
            ) from exc
    elif isinstance(value, datetime):
        dt = value
    else:
        raise RetentionError(
            RetentionErrorCode.INVALID_TIMESTAMP,
            f"unsupported timestamp type for '{field_name}'",
        )

    if dt.tzinfo is None or dt.utcoffset() is None:
        raise RetentionError(
            RetentionErrorCode.INVALID_TIMESTAMP,
            f"naive timestamp rejected for '{field_name}'",
        )
    return dt.astimezone(timezone.utc)


class FakeClock:
    """Deterministic monotonic UTC clock for retention tests."""

    def __init__(self, start: datetime | str) -> None:
        self._now = parse_utc_timestamp(start, "clock_start")

    def now(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> datetime:
        if delta < timedelta(0):
            raise RetentionError(
                RetentionErrorCode.CLOCK_REWIND,
                "virtual clock cannot move backwards",
            )
        self._now = self._now + delta
        return self._now


@dataclass(frozen=True)
class TenantRetentionPolicy:
    """Explicit per-tenant TTL policy with zero silent defaults (ADR 0003)."""

    tenant_id: str
    ttl: dict[DataClass, timedelta]
    consent_grace: timedelta = timedelta(0)
    max_future_skew: timedelta = timedelta(seconds=300)

    def __post_init__(self) -> None:
        if not self.tenant_id:
            raise RetentionError(
                RetentionErrorCode.POLICY_ERROR,
                "tenant_id must be non-empty",
            )
        missing = TENANT_GOVERNED_CLASSES - set(self.ttl)
        if missing:
            names = ", ".join(sorted(cls.value for cls in missing))
            raise RetentionError(
                RetentionErrorCode.POLICY_ERROR,
                f"tenant policy missing required TTL for: {names}",
            )
        for cls, duration in self.ttl.items():
            if cls not in TENANT_GOVERNED_CLASSES:
                raise RetentionError(
                    RetentionErrorCode.POLICY_ERROR,
                    f"data class {cls.value} does not support tenant TTL",
                )
            if not isinstance(duration, timedelta) or duration < timedelta(0):
                raise RetentionError(
                    RetentionErrorCode.POLICY_ERROR,
                    f"invalid TTL duration for {cls.value}",
                )
        if self.consent_grace < timedelta(0):
            raise RetentionError(
                RetentionErrorCode.POLICY_ERROR,
                "consent_grace cannot be negative",
            )
        if self.max_future_skew < timedelta(0):
            raise RetentionError(
                RetentionErrorCode.POLICY_ERROR,
                "max_future_skew cannot be negative",
            )


@dataclass(frozen=True)
class LegalHold:
    """Legal hold covering tenant, device, or single record over [placed_at, released_at)."""

    hold_id: str
    tenant_id: str
    scope: str  # "tenant" | "device" | "record"
    target_id: str | None
    placed_at: datetime
    released_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.scope not in ("tenant", "device", "record"):
            raise RetentionError(
                RetentionErrorCode.POLICY_ERROR,
                f"invalid legal hold scope: {self.scope}",
            )
        if (self.scope == "tenant") != (self.target_id is None):
            raise RetentionError(
                RetentionErrorCode.POLICY_ERROR,
                "target_id must be None for tenant scope and set for device/record scope",
            )
        placed = parse_utc_timestamp(self.placed_at, "placed_at")
        object.__setattr__(self, "placed_at", placed)
        if self.released_at is not None:
            released = parse_utc_timestamp(self.released_at, "released_at")
            if released < placed:
                raise RetentionError(
                    RetentionErrorCode.POLICY_ERROR,
                    "hold released_at cannot precede placed_at",
                )
            object.__setattr__(self, "released_at", released)

    def covers(self, record: RetentionRecord, at: datetime) -> bool:
        if record.data_class is DataClass.CATALOG_CURATED:
            return False
        if record.tenant_id != self.tenant_id or at < self.placed_at:
            return False
        if self.released_at is not None and at >= self.released_at:
            return False
        return (
            self.scope == "tenant"
            or (self.scope == "device" and record.device_id == self.target_id)
            or (self.scope == "record" and record.record_id == self.target_id)
        )


@dataclass(frozen=True)
class ConsentState:
    """Tenant-wide (device_id=None) or device-specific consent revocation state."""

    tenant_id: str
    device_id: str | None
    revoked_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.revoked_at is not None:
            object.__setattr__(
                self,
                "revoked_at",
                parse_utc_timestamp(self.revoked_at, "revoked_at"),
            )


@dataclass(frozen=True)
class RetentionRecord:
    """Lifecycle-managed record metadata (payload-free)."""

    record_id: str
    tenant_id: str
    data_class: DataClass
    ingested_at: datetime
    created_at: datetime
    payload_sha256: str
    observed_at: datetime | None = None
    device_id: str | None = None
    source_id: str | None = None
    source_record_id: str | None = None
    reprocessed_at: datetime | None = None
    catalog_id: str | None = None
    match_confidence: float | None = None
    unverified: bool = True
    collection: str = "user_data"

    def __post_init__(self) -> None:
        if self.data_class is DataClass.CATALOG_CURATED:
            raise RetentionError(
                RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION,
                "catalog_curated entries belong in CatalogCuratedEntry, not user_data records",
            )
        if self.data_class is DataClass.PLATFORM_BACKUPS:
            expected_collection = "all_collections_platform_artifact"
        else:
            expected_collection = "user_data"
        if self.collection != expected_collection:
            raise RetentionError(
                RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION,
                f"{self.data_class.value} must live in '{expected_collection}', not '{self.collection}'",
            )
        ingested = parse_utc_timestamp(self.ingested_at, "ingested_at")
        created = parse_utc_timestamp(self.created_at, "created_at")
        object.__setattr__(self, "ingested_at", ingested)
        object.__setattr__(self, "created_at", created)
        if self.data_class in SOURCE_DERIVED_CLASSES or self.observed_at is not None:
            observed = parse_utc_timestamp(self.observed_at, "observed_at")
            object.__setattr__(self, "observed_at", observed)
        if self.reprocessed_at is not None:
            reproc = parse_utc_timestamp(self.reprocessed_at, "reprocessed_at")
            object.__setattr__(self, "reprocessed_at", reproc)


@dataclass(frozen=True)
class CatalogCuratedEntry:
    """Shared catalog record in hardware_catalog or software_catalog (exempt from tenant TTL)."""

    catalog_id: str
    collection: str
    status: str = "verified"
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.collection not in ("hardware_catalog", "software_catalog"):
            raise RetentionError(
                RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION,
                f"invalid catalog collection '{self.collection}'",
            )
        bad_keys = {str(k).lower() for k in self.attributes} & FORBIDDEN_CATALOG_FIELDS
        if bad_keys:
            raise RetentionError(
                RetentionErrorCode.COLLECTION_BOUNDARY_VIOLATION,
                f"catalog_curated forbids unit/tenant fields: {sorted(bad_keys)}",
            )


@dataclass(frozen=True)
class LineageTombstone:
    """Payload-free deletion/expiry lineage record."""

    tombstone_id: str
    tenant_id: str
    data_class: DataClass
    record_id: str
    device_id: str | None
    source_id: str | None
    source_record_id: str | None
    payload_sha256: str
    reason: RetentionAction
    effective_at: datetime


@dataclass(frozen=True)
class Decision:
    record_id: str
    tenant_id: str
    data_class: DataClass
    action: RetentionAction
    detail: str
    expiry_anchor: datetime | None = None


@dataclass(frozen=True)
class ExpiryJobReport:
    job_id: str
    cutoff_at: datetime
    dry_run: bool
    status: str  # "completed" | "paused_mid_scan"
    decisions: tuple[Decision, ...]
    expired_ids: tuple[str, ...]
    held_ids: tuple[str, ...]
    retained_ids: tuple[str, ...]
    excluded_after_cutoff_ids: tuple[str, ...]
    tombstones_written: tuple[LineageTombstone, ...]
    changed_rows: int
    batches_executed: int


@dataclass(frozen=True)
class RestoreReconciliationReport:
    backup_id: str
    cutoff_at: datetime
    kept_ids: tuple[str, ...]
    removed_ids: tuple[str, ...]
    held_ids: tuple[str, ...]
    catalog_kept_ids: tuple[str, ...]


@dataclass
class _JobCheckpoint:
    job_id: str
    cutoff_at: datetime
    processed_keys: set[tuple[str, str, str]] = field(default_factory=set)
    completed: bool = False


def validate_intake_timestamps(
    *,
    observed_at: datetime | str | None,
    ingested_at: datetime | str | None,
    max_future_skew: timedelta = timedelta(seconds=300),
) -> tuple[datetime, datetime]:
    """Validate dual source timestamps fail-closed at ingestion."""
    obs = parse_utc_timestamp(observed_at, "observed_at")
    ing = parse_utc_timestamp(ingested_at, "ingested_at")
    if obs > ing + max_future_skew:
        raise RetentionError(
            RetentionErrorCode.FUTURE_DATED_TIMESTAMP,
            "observed_at exceeds ingested_at beyond allowed future clock skew",
        )
    return obs, ing


def resolve_expiry_anchor(record: RetentionRecord) -> datetime:
    """Return the exact expiry clock anchor for the record's data class.

    - Source-derived classes (`raw_lineage`, `device_observations`,
      `normalized_catalog_references`): `min(observed_at, ingested_at)` so late
      ingestion never silently extends retention and future-dated `observed_at`
      never pushes expiry forward.
    - `audit_logs`: explicit sink-commit compliance clock (`ingested_at`).
    - `platform_backups`: `created_at`.
    """
    if record.data_class in SOURCE_DERIVED_CLASSES:
        assert record.observed_at is not None
        return min(record.observed_at, record.ingested_at)
    if record.data_class is DataClass.AUDIT_LOGS:
        return record.ingested_at
    if record.data_class is DataClass.PLATFORM_BACKUPS:
        return record.created_at
    raise RetentionError(
        RetentionErrorCode.POLICY_ERROR,
        f"no expiry anchor defined for {record.data_class.value}",
    )


def _make_tombstone(
    record: RetentionRecord,
    reason: RetentionAction,
    effective_at: datetime,
) -> LineageTombstone:
    tombstone_id = str(
        uuid.uuid5(TOMBSTONE_NAMESPACE, f"{record.tenant_id}:{record.record_id}")
    )
    return LineageTombstone(
        tombstone_id=tombstone_id,
        tenant_id=record.tenant_id,
        data_class=record.data_class,
        record_id=record.record_id,
        device_id=record.device_id,
        source_id=record.source_id,
        source_record_id=record.source_record_id,
        payload_sha256=record.payload_sha256,
        reason=reason,
        effective_at=effective_at,
    )


@dataclass
class RetentionStoreEngine:
    """In-memory enforceable retention engine covering user_data + catalog isolation."""

    clock: FakeClock
    policies: dict[str, TenantRetentionPolicy] = field(default_factory=dict)
    records: dict[str, RetentionRecord] = field(default_factory=dict)
    catalog_entries: dict[str, CatalogCuratedEntry] = field(default_factory=dict)
    consents: dict[tuple[str, str | None], ConsentState] = field(default_factory=dict)
    holds: dict[str, LegalHold] = field(default_factory=dict)
    tombstones: dict[str, LineageTombstone] = field(default_factory=dict)
    audit_counts: dict[tuple[str, str, str], int] = field(default_factory=dict)
    checkpoints: dict[str, _JobCheckpoint] = field(default_factory=dict)

    def set_policy(self, policy: TenantRetentionPolicy) -> None:
        self.policies[policy.tenant_id] = policy

    def add_record(self, record: RetentionRecord) -> None:
        if record.record_id in self.records:
            raise RetentionError(
                RetentionErrorCode.POLICY_ERROR,
                f"duplicate record_id '{record.record_id}'",
            )
        self.records[record.record_id] = record

    def add_catalog_entry(self, entry: CatalogCuratedEntry) -> None:
        self.catalog_entries[entry.catalog_id] = entry

    def set_consent(self, consent: ConsentState) -> None:
        self.consents[(consent.tenant_id, consent.device_id)] = consent

    def place_hold(self, hold: LegalHold) -> None:
        self.holds[hold.hold_id] = hold

    def release_hold(self, hold_id: str, released_at: datetime | str | None = None) -> LegalHold:
        hold = self.holds[hold_id]
        release_ts = (
            self.clock.now()
            if released_at is None
            else parse_utc_timestamp(released_at, "released_at")
        )
        updated = LegalHold(
            hold_id=hold.hold_id,
            tenant_id=hold.tenant_id,
            scope=hold.scope,
            target_id=hold.target_id,
            placed_at=hold.placed_at,
            released_at=release_ts,
        )
        self.holds[hold_id] = updated
        return updated

    def reprocess_record(
        self,
        record_id: str,
        *,
        reprocessed_at: datetime | str,
        catalog_id: str | None = None,
        match_confidence: float | None = None,
        unverified: bool | None = None,
    ) -> RetentionRecord:
        """Reprocess a derived observation or catalog reference without extending its TTL."""
        at = parse_utc_timestamp(reprocessed_at, "reprocessed_at")
        if record_id not in self.records or record_id in self.tombstones:
            raise RetentionError(
                RetentionErrorCode.SOURCE_EXPIRED,
                f"cannot reprocess missing or tombstoned record '{record_id}'",
            )
        current = self.records[record_id]
        decision = self.decide(current, at)
        if decision.action in EXPIRED_ACTIONS:
            raise RetentionError(
                RetentionErrorCode.SOURCE_EXPIRED,
                f"cannot reprocess expired record '{record_id}'",
            )
        updated = replace(
            current,
            reprocessed_at=at,
            catalog_id=catalog_id if catalog_id is not None else current.catalog_id,
            match_confidence=(
                match_confidence
                if match_confidence is not None
                else current.match_confidence
            ),
            unverified=current.unverified if unverified is None else unverified,
        )
        self.records[record_id] = updated
        return updated

    def decide(
        self,
        record: RetentionRecord,
        cutoff_at: datetime | str,
        *,
        honor_holds: bool = True,
    ) -> Decision:
        at = parse_utc_timestamp(cutoff_at, "cutoff_at")
        policy = self.policies.get(record.tenant_id)
        if policy is None:
            raise RetentionError(
                RetentionErrorCode.POLICY_ERROR,
                f"no retention policy for tenant '{record.tenant_id}'",
            )

        anchor = resolve_expiry_anchor(record)
        if record.ingested_at > at:
            return Decision(
                record_id=record.record_id,
                tenant_id=record.tenant_id,
                data_class=record.data_class,
                action=RetentionAction.EXCLUDED_AFTER_CUTOFF,
                detail="ingested after repeatable job cutoff",
                expiry_anchor=anchor,
            )

        if honor_holds:
            for hold in self.holds.values():
                if hold.covers(record, at):
                    return Decision(
                        record_id=record.record_id,
                        tenant_id=record.tenant_id,
                        data_class=record.data_class,
                        action=RetentionAction.HELD,
                        detail=hold.hold_id,
                        expiry_anchor=anchor,
                    )

        if record.data_class in CONSENT_SCOPED_CLASSES:
            for key in ((record.tenant_id, record.device_id), (record.tenant_id, None)):
                consent = self.consents.get(key)
                if (
                    consent is not None
                    and consent.revoked_at is not None
                    and at >= consent.revoked_at + policy.consent_grace
                ):
                    return Decision(
                        record_id=record.record_id,
                        tenant_id=record.tenant_id,
                        data_class=record.data_class,
                        action=RetentionAction.EXPIRED_CONSENT,
                        detail="consent revoked plus grace elapsed",
                        expiry_anchor=anchor,
                    )

        if at >= anchor + policy.ttl[record.data_class]:
            return Decision(
                record_id=record.record_id,
                tenant_id=record.tenant_id,
                data_class=record.data_class,
                action=RetentionAction.EXPIRED_TTL,
                detail="ttl elapsed",
                expiry_anchor=anchor,
            )

        return Decision(
            record_id=record.record_id,
            tenant_id=record.tenant_id,
            data_class=record.data_class,
            action=RetentionAction.RETAINED,
            detail="within ttl",
            expiry_anchor=anchor,
        )

    def run_expiry_job(
        self,
        job_id: str,
        *,
        cutoff_at: datetime | str | None = None,
        batch_size: int = 100,
        stop_after_batches: int | None = None,
        dry_run: bool = False,
    ) -> ExpiryJobReport:
        """Execute or resume a deterministic, idempotent batched expiry job."""
        if batch_size <= 0:
            raise RetentionError(
                RetentionErrorCode.INVALID_BATCH_SIZE,
                "batch_size must be positive",
            )
        at = (
            self.clock.now()
            if cutoff_at is None
            else parse_utc_timestamp(cutoff_at, "cutoff_at")
        )

        checkpoint = self.checkpoints.get(job_id)
        if checkpoint is not None:
            if checkpoint.cutoff_at != at:
                raise RetentionError(
                    RetentionErrorCode.JOB_CUTOFF_MISMATCH,
                    f"job '{job_id}' already bound to cutoff {checkpoint.cutoff_at.isoformat()}",
                )
        else:
            checkpoint = _JobCheckpoint(job_id=job_id, cutoff_at=at)
            if not dry_run:
                self.checkpoints[job_id] = checkpoint

        ordered = sorted(
            self.records.values(),
            key=lambda r: (r.tenant_id, r.data_class.value, r.record_id),
        )

        # Fail closed on missing/invalid tenant policy before any state mutation.
        for rec in ordered:
            if rec.tenant_id not in self.policies:
                raise RetentionError(
                    RetentionErrorCode.POLICY_ERROR,
                    f"no retention policy for tenant '{rec.tenant_id}'",
                )

        if checkpoint.completed:
            return ExpiryJobReport(
                job_id=job_id,
                cutoff_at=at,
                dry_run=dry_run,
                status="completed",
                decisions=(),
                expired_ids=(),
                held_ids=(),
                retained_ids=(),
                excluded_after_cutoff_ids=(),
                tombstones_written=(),
                changed_rows=0,
                batches_executed=0,
            )

        remaining = [
            rec
            for rec in ordered
            if (rec.tenant_id, rec.data_class.value, rec.record_id)
            not in checkpoint.processed_keys
        ]

        decisions: list[Decision] = []
        expired_ids: list[str] = []
        held_ids: list[str] = []
        retained_ids: list[str] = []
        excluded_ids: list[str] = []
        tombstones_written: list[LineageTombstone] = []
        batches_executed = 0
        processed_in_call = 0

        for start in range(0, len(remaining), batch_size):
            if stop_after_batches is not None and batches_executed >= stop_after_batches:
                break
            batch = remaining[start : start + batch_size]
            batches_executed += 1
            for rec in batch:
                processed_in_call += 1
                decision = self.decide(rec, at)
                decision = self.decide(rec, at)
                decisions.append(decision)
                key = (rec.tenant_id, rec.data_class.value, rec.record_id)
                if decision.action is RetentionAction.EXCLUDED_AFTER_CUTOFF:
                    excluded_ids.append(rec.record_id)
                elif decision.action is RetentionAction.HELD:
                    held_ids.append(rec.record_id)
                elif decision.action is RetentionAction.RETAINED:
                    retained_ids.append(rec.record_id)
                elif decision.action in EXPIRED_ACTIONS:
                    expired_ids.append(rec.record_id)
                    if not dry_run:
                        if rec.data_class in TOMBSTONED_CLASSES:
                            tomb = _make_tombstone(rec, decision.action, at)
                            if rec.record_id not in self.tombstones:
                                self.tombstones[rec.record_id] = tomb
                                tombstones_written.append(tomb)
                        del self.records[rec.record_id]
                if not dry_run:
                    checkpoint.processed_keys.add(key)
                    cnt_key = (rec.tenant_id, rec.data_class.value, decision.action.value)
                    self.audit_counts[cnt_key] = self.audit_counts.get(cnt_key, 0) + 1

        all_done = processed_in_call == len(remaining)
        status = "completed" if all_done else "paused_mid_scan"
        if not dry_run and all_done:
            checkpoint.completed = True

        return ExpiryJobReport(
            job_id=job_id,
            cutoff_at=at,
            dry_run=dry_run,
            status=status,
            decisions=tuple(decisions),
            expired_ids=tuple(sorted(expired_ids)),
            held_ids=tuple(sorted(held_ids)),
            retained_ids=tuple(sorted(retained_ids)),
            excluded_after_cutoff_ids=tuple(sorted(excluded_ids)),
            tombstones_written=tuple(tombstones_written),
            changed_rows=len(expired_ids) if not dry_run else 0,
            batches_executed=batches_executed,
        )

    def reconcile_restore(
        self,
        backup_id: str,
        snapshot_records: list[RetentionRecord],
        snapshot_catalog: list[CatalogCuratedEntry] = (),
        *,
        cutoff_at: datetime | str | None = None,
    ) -> RestoreReconciliationReport:
        """Reconcile a restored backup snapshot against tombstones, policy, and active holds."""
        at = (
            self.clock.now()
            if cutoff_at is None
            else parse_utc_timestamp(cutoff_at, "cutoff_at")
        )
        tombstoned_ids = {
            rid
            for rid, tomb in self.tombstones.items()
            if tomb.effective_at <= at
        }
        kept: list[str] = []
        removed: list[str] = []
        held: list[str] = []

        for rec in sorted(snapshot_records, key=lambda r: r.record_id):
            unheld = self.decide(rec, at, honor_holds=False)
            should_remove = (
                rec.record_id in tombstoned_ids or unheld.action in EXPIRED_ACTIONS
            )
            if not should_remove:
                kept.append(rec.record_id)
                continue
            held_decision = self.decide(rec, at, honor_holds=True)
            if held_decision.action is RetentionAction.HELD:
                held.append(rec.record_id)
            else:
                removed.append(rec.record_id)

        catalog_kept = sorted(entry.catalog_id for entry in snapshot_catalog)
        return RestoreReconciliationReport(
            backup_id=backup_id,
            cutoff_at=at,
            kept_ids=tuple(kept),
            removed_ids=tuple(removed),
            held_ids=tuple(held),
            catalog_kept_ids=tuple(catalog_kept),
        )


def parse_data_class_matrix_from_doc(markdown_text: str) -> list[dict[str, Any]]:
    """Parse the marker-delimited data-class matrix from docs/security/retention.md."""
    match = re.search(
        r"<!-- BEGIN data-class-matrix -->\s*(.*?)\s*<!-- END data-class-matrix -->",
        markdown_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("missing data-class-matrix markers in docs/security/retention.md")

    lines = [line.strip() for line in match.group(1).splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise ValueError("data-class-matrix table has fewer than 3 lines")

    rows: list[dict[str, Any]] = []
    for line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != 8:
            raise ValueError(f"unexpected column count in data-class-matrix row: {cells}")
        rows.append(
            {
                "data_class": cells[0],
                "canonical_class": cells[1],
                "collection": cells[2],
                "owner": cells[3],
                "expiry_clock": cells[4],
                "consent_scoped": cells[5] == "true",
                "tombstone_on_expiry": cells[6] == "true",
                "backup_policy": cells[7],
            }
        )
    return rows
