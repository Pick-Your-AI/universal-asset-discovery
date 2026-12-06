"""Retention engine for user_data: four classes, consent, legal hold, tombstones.

Contract: docs/architecture/contracts/e14-14-retention-policy.md.
Standard library only (Python 3.12+). The engine sees record metadata and a
payload digest, never payloads. Time comes from an injected clock, so a dry
run on a VirtualClock is deterministic.

Precedence for each record at time `at`:
  1. an active legal hold that covers it      -> HELD (nothing else applies)
  2. consent revoked (raw_data, projected_history only)
                                               -> EXPIRED_CONSENT
  3. created_at + tenant TTL for its class <= at -> EXPIRED_TTL
  4. otherwise                                -> RETAINED
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import uuid

TOMBSTONE_NAMESPACE = uuid.UUID("5b0f7c1e-9a52-4c1e-8d43-e14140001081")


class RetentionClass(str, Enum):
    RAW_DATA = "raw_data"
    PROJECTED_HISTORY = "projected_history"
    AUDIT_LOGS = "audit_logs"
    PLATFORM_BACKUPS = "platform_backups"


CONSENT_SCOPED = frozenset({RetentionClass.RAW_DATA, RetentionClass.PROJECTED_HISTORY})
# audit_logs expiry keeps only the aggregate counts; a tombstone per expired
# audit event would be a new per-record trail of the same event.
TOMBSTONED = frozenset({RetentionClass.RAW_DATA, RetentionClass.PROJECTED_HISTORY,
                        RetentionClass.PLATFORM_BACKUPS})


class Action(str, Enum):
    RETAINED = "retained"
    HELD = "held"
    EXPIRED_TTL = "expired_ttl"
    EXPIRED_CONSENT = "expired_consent"


EXPIRED = frozenset({Action.EXPIRED_TTL, Action.EXPIRED_CONSENT})


class PolicyError(ValueError):
    """A policy is missing or invalid. The engine fails closed: nothing expires."""


def _utc(ts):
    if ts.tzinfo is None:
        raise PolicyError(f"naive datetime {ts!r}: use timezone-aware UTC")
    return ts.astimezone(timezone.utc)


class VirtualClock:
    def __init__(self, start):
        self._now = _utc(start)

    def now(self):
        return self._now

    def advance(self, delta):
        if delta < timedelta(0):
            raise ValueError("a virtual clock does not go backwards")
        self._now += delta
        return self._now


@dataclass(frozen=True)
class TenantPolicy:
    """Explicit TTL for every class. There are no defaults (ADR 0003: no numeric targets yet)."""
    tenant_id: str
    ttl: dict
    consent_grace: timedelta = timedelta(0)

    def __post_init__(self):
        if not self.tenant_id:
            raise PolicyError("tenant_id is empty")
        missing = set(RetentionClass) - set(self.ttl)
        if missing:
            raise PolicyError(f"tenant {self.tenant_id}: no TTL for {sorted(c.value for c in missing)}")
        for cls, ttl in self.ttl.items():
            if not isinstance(ttl, timedelta) or ttl < timedelta(0):
                raise PolicyError(f"tenant {self.tenant_id}: invalid TTL for {cls}")
        if self.consent_grace < timedelta(0):
            raise PolicyError(f"tenant {self.tenant_id}: negative consent_grace")


@dataclass(frozen=True)
class Record:
    """Metadata of one lifecycle-managed item in user_data or the backup catalog."""
    record_id: str
    tenant_id: str
    record_class: RetentionClass
    created_at: datetime
    payload_sha256: str
    device_id: str | None = None
    source_id: str | None = None
    source_record_id: str | None = None


@dataclass(frozen=True)
class Consent:
    """device_id None means a tenant-wide consent."""
    tenant_id: str
    device_id: str | None
    revoked_at: datetime | None = None


@dataclass(frozen=True)
class LegalHold:
    hold_id: str
    tenant_id: str
    scope: str  # "tenant" | "device" | "record"
    target_id: str | None
    placed_at: datetime
    released_at: datetime | None = None

    def __post_init__(self):
        if self.scope not in ("tenant", "device", "record"):
            raise PolicyError(f"hold {self.hold_id}: unknown scope {self.scope!r}")
        if (self.scope == "tenant") != (self.target_id is None):
            raise PolicyError(f"hold {self.hold_id}: target_id must be set exactly for device/record scope")

    def covers(self, record, at):
        if record.tenant_id != self.tenant_id or at < _utc(self.placed_at):
            return False
        if self.released_at is not None and at >= _utc(self.released_at):
            return False
        return (self.scope == "tenant"
                or (self.scope == "device" and record.device_id == self.target_id)
                or (self.scope == "record" and record.record_id == self.target_id))


@dataclass(frozen=True)
class Tombstone:
    """Payload-free lineage of a removed record: identifiers, digest, reason, time."""
    tombstone_id: str
    tenant_id: str
    record_class: RetentionClass
    record_id: str
    device_id: str | None
    source_id: str | None
    source_record_id: str | None
    payload_sha256: str
    reason: Action
    effective_at: datetime


@dataclass(frozen=True)
class Decision:
    record_id: str
    action: Action
    detail: str


@dataclass(frozen=True)
class SweepReport:
    at: datetime
    dry_run: bool
    decisions: tuple
    counts: dict  # (tenant_id, record_class, action) -> int
    tombstones: tuple


@dataclass(frozen=True)
class RestoreReport:
    backup_id: str
    at: datetime
    kept: tuple
    removed: tuple   # tombstoned or expired now: never promoted
    held: tuple      # tombstoned or expired, but covered by an active hold
    counts: dict


@dataclass
class RetentionEngine:
    clock: object
    policies: dict = field(default_factory=dict)
    records: dict = field(default_factory=dict)
    consents: dict = field(default_factory=dict)
    holds: dict = field(default_factory=dict)
    tombstones: list = field(default_factory=list)
    audit_counts: list = field(default_factory=list)  # one SweepReport.counts per committed sweep

    def set_policy(self, policy):
        self.policies[policy.tenant_id] = policy

    def add(self, record):
        if record.record_id in self.records:
            raise ValueError(f"duplicate record {record.record_id}")
        self.records[record.record_id] = record

    def set_consent(self, consent):
        self.consents[(consent.tenant_id, consent.device_id)] = consent

    def place_hold(self, hold):
        self.holds[hold.hold_id] = hold

    def release_hold(self, hold_id):
        hold = self.holds[hold_id]
        self.holds[hold_id] = LegalHold(hold.hold_id, hold.tenant_id, hold.scope, hold.target_id,
                                        hold.placed_at, self.clock.now())

    def decide(self, record, at, honor_holds=True):
        policy = self.policies.get(record.tenant_id)
        if policy is None:
            raise PolicyError(f"no retention policy for tenant {record.tenant_id}")
        for hold in self.holds.values() if honor_holds else ():
            if hold.covers(record, at):
                return Decision(record.record_id, Action.HELD, hold.hold_id)
        if record.record_class in CONSENT_SCOPED:
            for key in ((record.tenant_id, record.device_id), (record.tenant_id, None)):
                consent = self.consents.get(key)
                if consent and consent.revoked_at and at >= _utc(consent.revoked_at) + policy.consent_grace:
                    return Decision(record.record_id, Action.EXPIRED_CONSENT, "consent revoked")
        if at >= _utc(record.created_at) + policy.ttl[record.record_class]:
            return Decision(record.record_id, Action.EXPIRED_TTL, "ttl elapsed")
        return Decision(record.record_id, Action.RETAINED, "within ttl")

    def sweep(self, dry_run=True):
        """Decide every record at clock.now(). Changes state only when dry_run is False."""
        at = _utc(self.clock.now())
        decisions, counts, tombstones = [], {}, []
        for record_id in sorted(self.records):
            record = self.records[record_id]
            decision = self.decide(record, at)
            decisions.append(decision)
            key = (record.tenant_id, record.record_class.value, decision.action.value)
            counts[key] = counts.get(key, 0) + 1
            if decision.action in EXPIRED and record.record_class in TOMBSTONED:
                tombstones.append(_tombstone(record, decision.action, at))
        if not dry_run:
            for decision in decisions:
                if decision.action in EXPIRED:
                    del self.records[decision.record_id]
            self.tombstones.extend(tombstones)
            self.audit_counts.append(dict(counts))
        return SweepReport(at, dry_run, tuple(decisions), counts, tuple(tombstones))

    def reconcile_restore(self, backup_id, snapshot):
        """Check restored records before promotion: a record that has a tombstone,
        or that the current policy expires, is removed unless a hold covers it."""
        at = _utc(self.clock.now())
        tombstoned = {t.record_id for t in self.tombstones if t.effective_at <= at}
        kept, removed, held, counts = [], [], [], {}
        for record in snapshot:
            unheld = self.decide(record, at, honor_holds=False)  # fails closed without a policy
            gone = record.record_id in tombstoned or unheld.action in EXPIRED
            if not gone:
                bucket, name = kept, "kept"
            elif self.decide(record, at).action is Action.HELD:
                bucket, name = held, "held"
            else:
                bucket, name = removed, "removed"
            bucket.append(record.record_id)
            key = (record.tenant_id, record.record_class.value, name)
            counts[key] = counts.get(key, 0) + 1
        return RestoreReport(backup_id, at, tuple(sorted(kept)), tuple(sorted(removed)),
                             tuple(sorted(held)), counts)


def _tombstone(record, reason, at):
    tombstone_id = str(uuid.uuid5(TOMBSTONE_NAMESPACE, f"{record.tenant_id}:{record.record_id}"))
    return Tombstone(tombstone_id, record.tenant_id, record.record_class, record.record_id,
                     record.device_id, record.source_id, record.source_record_id,
                     record.payload_sha256, reason, at)
