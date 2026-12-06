"""Subject deletion contract across storage, views, copies, and backups (#1216).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP14 (#1200) & UAD-E16-WP14-T01 (#1216): Delete tenant/subject/device
    data across primary user_data tables, permitted derived views, and
    asynchronous copies without deleting independent hardware_catalog or
    software_catalog facts and without exposing identifiers in verifiable
    deletion receipts; explicitly report blocked backup classes and legal holds.
  - UAD-E16-WP14-T01-ST01 (#1241): Five-phase deletion state machine separating
    request_authentication, scope_verification, purge, retry, and
    final_acknowledgement; rejected or mismatched requests never mutate state;
    idempotency key replay vs conflict handling.
  - UAD-E16-WP14-T01-ST02 (#1242): Restore-time tombstone and legal-hold
    reconciliation with time-bound evidence, preventing previously deleted
    records from being re-exposed after snapshot restore.
"""

from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any
import uuid

TOMBSTONE_NAMESPACE = uuid.UUID("7f3b8c10-4e92-4a2b-9d11-e16140001216")
RECEIPT_DOMAIN = "uad:e16:wp14:deletion-receipt:v1"

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

USER_DATA_RECORD_TABLES: tuple[str, ...] = (
    "raw_envelopes",
    "observations",
    "installations",
    "telemetry",
    "devices",
    "enrollments",
)

DERIVED_VIEW_TABLES: tuple[str, ...] = (
    "device_inventory_view",
    "search_index_docs",
)

ASYNC_COPY_TABLES: tuple[str, ...] = (
    "export_staging",
    "replication_queue",
    "cache_entries",
)

CATALOG_TABLES: tuple[str, ...] = (
    "hardware_catalog",
    "software_catalog",
)

ALLOWED_DELETION_ROLES: frozenset[str] = frozenset({
    "human_user",
    "tenant_admin",
    "platform_operator",
})

RECEIPT_FORBIDDEN_KEY_NAMES: frozenset[str] = frozenset({
    "tenant_id",
    "subject_id",
    "device_id",
    "actor_id",
    "unit_serial",
    "serial_number",
    "username",
    "email",
    "raw_value",
    "source_payload",
    "password",
    "secret",
    "api_key",
    "token",
})


class DeletionState(str, Enum):
    RECEIVED = "RECEIVED"
    AUTHENTICATED = "AUTHENTICATED"
    REJECTED_AUTH = "REJECTED_AUTH"
    SCOPE_VERIFIED = "SCOPE_VERIFIED"
    REJECTED_SCOPE = "REJECTED_SCOPE"
    IDEMPOTENT_REPLAY = "IDEMPOTENT_REPLAY"
    PURGING = "PURGING"
    PURGE_PARTIAL = "PURGE_PARTIAL"
    RETRYING = "RETRYING"
    PURGE_COMPLETE = "PURGE_COMPLETE"
    FAILED_RETRY_EXHAUSTED = "FAILED_RETRY_EXHAUSTED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    FAILED_RECEIPT_GENERATION = "FAILED_RECEIPT_GENERATION"


class DeletionErrorCode(str, Enum):
    UNAUTHENTICATED = "unauthenticated_request"
    UNAUTHORIZED_ROLE = "unauthorized_role"
    STEP_UP_REQUIRED = "step_up_required"
    TENANT_MISMATCH = "tenant_mismatch"
    UNKNOWN_SCOPE = "unknown_subject_scope"
    INVALID_TIMESTAMP = "invalid_timestamp"
    MISSING_IDEMPOTENCY_KEY = "missing_idempotency_key"
    IDEMPOTENCY_CONFLICT = "idempotency_key_conflict"
    TRANSIENT_FAILURE = "transient_copy_purge_failure"
    RETRY_EXHAUSTED = "retry_budget_exhausted"
    SUBJECT_DELETED = "rejected_subject_deleted"
    EVIDENCE_EXPIRED = "evidence_window_expired"
    UNRECONCILED_RESTORE = "unreconciled_restore_blocked"
    RECEIPT_REDACTION_VIOLATION = "receipt_redaction_violation"
    RECEIPT_DIGEST_MISMATCH = "receipt_digest_mismatch"


class DeletionError(Exception):
    """Fail-closed deletion contract error with identifier-free sanitized output."""

    def __init__(self, code: DeletionErrorCode, message: str) -> None:
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.message = message

    def to_sanitized_dict(self) -> dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.message,
            "details": {},
        }


def parse_utc_timestamp(value: Any, field_name: str) -> datetime:
    """Parse a required timezone-aware UTC ISO-8601 timestamp fail closed."""
    if value is None or not isinstance(value, str) or not value.strip():
        raise DeletionError(
            DeletionErrorCode.INVALID_TIMESTAMP,
            f"required timestamp '{field_name}' is missing or empty",
        )
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise DeletionError(
            DeletionErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' is not valid ISO-8601",
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise DeletionError(
            DeletionErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' must include a UTC timezone offset",
        )
    if parsed.utcoffset().total_seconds() != 0:
        raise DeletionError(
            DeletionErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' must use UTC (+00:00 or Z)",
        )
    return parsed.astimezone(timezone.utc)


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _opaque_digest(label: str, *parts: str) -> str:
    joined = "|".join([RECEIPT_DOMAIN, label, *parts]).encode("utf-8")
    return hashlib.sha256(joined).hexdigest()


def _validate_uuid(value: Any, label: str) -> str:
    if not isinstance(value, str) or not UUID_RE.match(value):
        raise DeletionError(
            DeletionErrorCode.UNKNOWN_SCOPE,
            f"invalid UUID for {label}",
        )
    return value.lower()


@dataclass(frozen=True)
class DeletionPrincipal:
    """Verified caller identity requesting a subject/device/tenant deletion."""

    actor_id: str
    role: str
    tenant_id: str
    subject_id: str | None = None
    authenticated: bool = True
    step_up_verified: bool = True
    operator_opt_in_signed: bool = False


@dataclass(frozen=True)
class DeletionRequest:
    """Explicitly scoped subject, device, or tenant deletion request."""

    tenant_id: str
    scope_kind: str  # "tenant" | "subject" | "device"
    target_id: str | None
    idempotency_key: str
    requested_at: str


@dataclass(frozen=True)
class LegalHold:
    """Legal hold covering tenant, device, or record scope (wins over deletion)."""

    hold_id: str
    tenant_id: str
    scope: str  # "tenant" | "device" | "record"
    target_id: str | None
    placed_at: datetime
    released_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.scope not in ("tenant", "device", "record"):
            raise DeletionError(
                DeletionErrorCode.UNKNOWN_SCOPE,
                f"invalid legal hold scope '{self.scope}'",
            )
        if (self.scope == "tenant") != (self.target_id is None):
            raise DeletionError(
                DeletionErrorCode.UNKNOWN_SCOPE,
                "legal hold target_id must be None iff scope == 'tenant'",
            )

    def covers(self, record: dict[str, Any], at: datetime) -> bool:
        if record.get("tenant_id") != self.tenant_id:
            return False
        if at < self.placed_at:
            return False
        if self.released_at is not None and at >= self.released_at:
            return False
        if self.scope == "tenant":
            return True
        if self.scope == "device":
            return record.get("device_id") == self.target_id
        return record.get("record_id") == self.target_id


@dataclass(frozen=True)
class DeletionTombstone:
    """Payload-free, time-bound deletion lineage record stored in user_data."""

    tombstone_id: str
    tenant_id: str
    target_store: str
    record_id: str
    subject_id: str | None
    device_id: str | None
    source_id: str | None
    source_record_id: str | None
    payload_sha256: str | None
    reason: str
    effective_at: str
    evidence_expires_at: str


@dataclass(frozen=True)
class DeletionFence:
    """Active barrier preventing in-flight ingestion from resurrecting deleted scope."""

    fence_id: str
    tenant_id: str
    scope_kind: str
    target_id: str | None
    effective_at: str
    evidence_expires_at: str

    def blocks_record(self, record: dict[str, Any], at: datetime) -> bool:
        if record.get("tenant_id") != self.tenant_id:
            return False
        eff = parse_utc_timestamp(self.effective_at, "fence.effective_at")
        exp = parse_utc_timestamp(self.evidence_expires_at, "fence.evidence_expires_at")
        if at > exp:
            return False
        obs_raw = record.get("observed_at")
        if obs_raw is not None:
            obs_at = parse_utc_timestamp(obs_raw, "record.observed_at")
            if obs_at > eff and at < eff:
                return False
        if self.scope_kind == "tenant":
            return True
        if self.scope_kind == "device":
            return record.get("device_id") == self.target_id
        return record.get("subject_id") == self.target_id


@dataclass(frozen=True)
class DeletionExecutionResult:
    """Outcome of executing the 5-phase deletion state machine."""

    final_state: DeletionState
    state_history: tuple[str, ...]
    idempotent_replay: bool
    receipt: dict[str, Any] | None
    error: DeletionError | None = None


def _matches_scope(record: dict[str, Any], tenant_id: str, scope_kind: str, target_id: str | None) -> bool:
    if record.get("tenant_id") != tenant_id:
        return False
    if scope_kind == "tenant":
        return True
    if scope_kind == "device":
        return record.get("device_id") == target_id
    if scope_kind == "subject":
        return record.get("subject_id") == target_id
    return False


def _collect_keys_and_strings(obj: Any, keys: set[str], strings: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k).lower())
            _collect_keys_and_strings(v, keys, strings)
    elif isinstance(obj, list):
        for item in obj:
            _collect_keys_and_strings(item, keys, strings)
    elif isinstance(obj, str):
        strings.append(obj)


def verify_receipt_redaction(
    receipt: dict[str, Any],
    sensitive_identifiers: list[str] | tuple[str, ...] = (),
) -> None:
    """Assert that a verifiable receipt exposes zero raw identifiers or forbidden keys."""
    found_keys: set[str] = set()
    found_strings: list[str] = []
    _collect_keys_and_strings(receipt, found_keys, found_strings)
    leaked_keys = sorted(RECEIPT_FORBIDDEN_KEY_NAMES & found_keys)
    if leaked_keys:
        raise DeletionError(
            DeletionErrorCode.RECEIPT_REDACTION_VIOLATION,
            f"receipt exposed forbidden keys: {', '.join(leaked_keys)}",
        )
    rendered = "\n".join(found_strings).lower()
    for ident in sensitive_identifiers:
        if ident and ident.lower() in rendered:
            raise DeletionError(
                DeletionErrorCode.RECEIPT_REDACTION_VIOLATION,
                "receipt exposed a raw subject, device, tenant, or actor identifier",
            )


def verify_receipt_digest(receipt: dict[str, Any]) -> None:
    """Verify the SHA-256 digest binding a deletion or restore receipt."""
    body = {k: v for k, v in receipt.items() if k != "receipt_digest"}
    expected = _canonical_sha256(body)
    if receipt.get("receipt_digest") != expected:
        raise DeletionError(
            DeletionErrorCode.RECEIPT_DIGEST_MISMATCH,
            "receipt digest does not match canonical payload",
        )


class SubjectDeletionStore:
    """In-memory three-collection, derived-view, async-copy, and backup deletion engine."""

    def __init__(
        self,
        dataset: dict[str, Any],
        *,
        evidence_retention_days: int = 90,
        max_purge_retries: int = 3,
    ) -> None:
        self.evidence_retention_days = evidence_retention_days
        self.max_purge_retries = max_purge_retries

        self.user_data: dict[str, list[dict[str, Any]]] = {
            table: copy.deepcopy(dataset.get(table, []))
            for table in (*USER_DATA_RECORD_TABLES, "consents")
        }
        self.derived_views: dict[str, list[dict[str, Any]]] = {
            table: copy.deepcopy(dataset.get("derived_views", {}).get(table, []))
            for table in DERIVED_VIEW_TABLES
        }
        self.async_copies: dict[str, list[dict[str, Any]]] = {
            table: copy.deepcopy(dataset.get("async_copies", {}).get(table, []))
            for table in ASYNC_COPY_TABLES
        }
        self.hardware_catalog: list[dict[str, Any]] = copy.deepcopy(
            dataset.get("hardware_catalog", [])
        )
        self.software_catalog: list[dict[str, Any]] = copy.deepcopy(
            dataset.get("software_catalog", [])
        )
        self.backups: list[dict[str, Any]] = copy.deepcopy(dataset.get("backups", []))

        self.tombstones: list[DeletionTombstone] = []
        self.fences: list[DeletionFence] = []
        self.legal_holds: list[LegalHold] = []
        self.audit_logs: list[dict[str, Any]] = []
        self._idempotency_registry: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}

    def register_legal_hold(self, hold: LegalHold) -> None:
        self.legal_holds.append(hold)

    def known_tenants(self) -> set[str]:
        tenants: set[str] = set()
        for rows in self.user_data.values():
            for row in rows:
                if row.get("tenant_id"):
                    tenants.add(row["tenant_id"])
        return tenants

    def all_sensitive_identifiers(self) -> list[str]:
        values: set[str] = set()
        for store in (self.user_data, self.derived_views, self.async_copies):
            for rows in store.values():
                for row in rows:
                    for field_name in ("tenant_id", "subject_id", "device_id"):
                        if row.get(field_name):
                            values.add(str(row[field_name]))
        for hold in self.legal_holds:
            values.add(hold.hold_id)
            if hold.target_id:
                values.add(hold.target_id)
        return sorted(values)

    def snapshot_state(self) -> dict[str, Any]:
        """Return a deep snapshot of mutable data and catalog tables for parity assertions."""
        return copy.deepcopy({
            "user_data": self.user_data,
            "derived_views": self.derived_views,
            "async_copies": self.async_copies,
            "hardware_catalog": self.hardware_catalog,
            "software_catalog": self.software_catalog,
            "tombstones": [asdict(t) for t in self.tombstones],
            "fences": [asdict(f) for f in self.fences],
            "audit_logs": self.audit_logs,
        })

    def _authenticate(self, principal: DeletionPrincipal, request: DeletionRequest) -> None:
        if not principal.authenticated or not principal.actor_id.strip():
            raise DeletionError(
                DeletionErrorCode.UNAUTHENTICATED,
                "deletion caller is not authenticated",
            )
        if principal.role not in ALLOWED_DELETION_ROLES:
            raise DeletionError(
                DeletionErrorCode.UNAUTHORIZED_ROLE,
                f"role '{principal.role}' is not permitted to invoke subject deletion",
            )
        if principal.role == "platform_operator" and not principal.operator_opt_in_signed:
            raise DeletionError(
                DeletionErrorCode.UNAUTHORIZED_ROLE,
                "platform_operator requires signed authorization to request deletion",
            )
        if not principal.step_up_verified:
            raise DeletionError(
                DeletionErrorCode.STEP_UP_REQUIRED,
                "step-up verification is required for subject deletion",
            )
        if principal.role == "human_user":
            if request.scope_kind == "tenant":
                raise DeletionError(
                    DeletionErrorCode.UNAUTHORIZED_ROLE,
                    "human_user cannot delete an entire tenant",
                )
            if request.scope_kind == "subject" and principal.subject_id != request.target_id:
                raise DeletionError(
                    DeletionErrorCode.UNAUTHORIZED_ROLE,
                    "human_user can only delete its own subject scope",
                )

    def _verify_scope_and_idempotency(
        self,
        principal: DeletionPrincipal,
        request: DeletionRequest,
    ) -> tuple[datetime, str, dict[str, Any] | None]:
        req_at = parse_utc_timestamp(request.requested_at, "requested_at")
        tenant_id = _validate_uuid(request.tenant_id, "request.tenant_id")
        principal_tenant = _validate_uuid(principal.tenant_id, "principal.tenant_id")

        if principal_tenant != tenant_id:
            raise DeletionError(
                DeletionErrorCode.TENANT_MISMATCH,
                "authenticated tenant does not match target tenant",
            )
        if tenant_id not in self.known_tenants():
            raise DeletionError(
                DeletionErrorCode.TENANT_MISMATCH,
                "target tenant does not exist in user_data",
            )
        if request.scope_kind not in ("tenant", "subject", "device"):
            raise DeletionError(
                DeletionErrorCode.UNKNOWN_SCOPE,
                f"unsupported scope_kind '{request.scope_kind}'",
            )
        if request.scope_kind == "tenant":
            if request.target_id is not None:
                raise DeletionError(
                    DeletionErrorCode.UNKNOWN_SCOPE,
                    "tenant-wide deletion must set target_id=None",
                )
        elif request.scope_kind == "device":
            _validate_uuid(request.target_id, "request.target_id")
        elif not isinstance(request.target_id, str) or not request.target_id.strip():
            raise DeletionError(
                DeletionErrorCode.UNKNOWN_SCOPE,
                "subject deletion requires non-empty target_id",
            )

        if not isinstance(request.idempotency_key, str) or not request.idempotency_key.strip():
            raise DeletionError(
                DeletionErrorCode.MISSING_IDEMPOTENCY_KEY,
                "idempotency_key is required",
            )

        canonical_scope = _canonical_sha256({
            "tenant_id": tenant_id,
            "scope_kind": request.scope_kind,
            "target_id": request.target_id,
        })
        reg_key = (tenant_id, request.idempotency_key)
        if reg_key in self._idempotency_registry:
            prior_scope, prior_receipt = self._idempotency_registry[reg_key]
            if prior_scope != canonical_scope:
                raise DeletionError(
                    DeletionErrorCode.IDEMPOTENCY_CONFLICT,
                    "idempotency_key already bound to a different deletion target",
                )
            return req_at, canonical_scope, copy.deepcopy(prior_receipt)

        return req_at, canonical_scope, None

    def _is_held(self, record: dict[str, Any], at: datetime) -> list[LegalHold]:
        return [hold for hold in self.legal_holds if hold.covers(record, at)]

    def _record_tombstone(
        self,
        *,
        tenant_id: str,
        target_store: str,
        record: dict[str, Any],
        effective_at: datetime,
        expires_at: datetime,
    ) -> DeletionTombstone:
        rec_id = str(record["record_id"])
        tomb_id = str(
            uuid.uuid5(TOMBSTONE_NAMESPACE, f"{tenant_id}|{target_store}|{rec_id}")
        )
        for existing in self.tombstones:
            if existing.tombstone_id == tomb_id:
                return existing
        tombstone = DeletionTombstone(
            tombstone_id=tomb_id,
            tenant_id=tenant_id,
            target_store=target_store,
            record_id=rec_id,
            subject_id=record.get("subject_id"),
            device_id=record.get("device_id"),
            source_id=record.get("source_id"),
            source_record_id=record.get("source_record_id"),
            payload_sha256=record.get("payload_sha256"),
            reason="subject_deletion",
            effective_at=effective_at.isoformat().replace("+00:00", "Z"),
            evidence_expires_at=expires_at.isoformat().replace("+00:00", "Z"),
        )
        self.tombstones.append(tombstone)
        return tombstone

    def _purge_store_group(
        self,
        *,
        group_name: str,
        store_map: dict[str, list[dict[str, Any]]],
        tenant_id: str,
        scope_kind: str,
        target_id: str | None,
        effective_at: datetime,
        expires_at: datetime,
        transient_failures: dict[str, int],
        attempt_tracker: dict[str, int],
        deleted_counts: dict[str, int],
        held_counts: dict[str, int],
        blocked_holds_seen: dict[str, LegalHold],
        written_tombstone_ids: list[str],
    ) -> list[str]:
        failed_targets: list[str] = []
        for table, rows in store_map.items():
            full_target = f"{group_name}.{table}"
            remaining_failures = transient_failures.get(full_target, 0)
            attempts = attempt_tracker.get(full_target, 0) + 1
            attempt_tracker[full_target] = attempts
            if remaining_failures > 0 and attempts <= remaining_failures:
                failed_targets.append(full_target)
                continue

            if table == "consents":
                for row in rows:
                    if _matches_scope(row, tenant_id, scope_kind, target_id):
                        matching_holds = self._is_held(row, effective_at)
                        if matching_holds:
                            held_counts[full_target] = held_counts.get(full_target, 0) + 1
                            for hold in matching_holds:
                                blocked_holds_seen[hold.hold_id] = hold
                        elif row.get("state") != "withdrawn_for_deletion":
                            row["state"] = "withdrawn_for_deletion"
                            row["withdrawn_at"] = effective_at.isoformat().replace("+00:00", "Z")
                            deleted_counts[full_target] = deleted_counts.get(full_target, 0) + 1
                            tomb = self._record_tombstone(
                                tenant_id=tenant_id,
                                target_store=full_target,
                                record=row,
                                effective_at=effective_at,
                                expires_at=expires_at,
                            )
                            written_tombstone_ids.append(tomb.tombstone_id)
                continue

            kept_rows: list[dict[str, Any]] = []
            for row in rows:
                if not _matches_scope(row, tenant_id, scope_kind, target_id):
                    kept_rows.append(row)
                    continue
                matching_holds = self._is_held(row, effective_at)
                if matching_holds:
                    kept_rows.append(row)
                    held_counts[full_target] = held_counts.get(full_target, 0) + 1
                    for hold in matching_holds:
                        blocked_holds_seen[hold.hold_id] = hold
                    continue
                deleted_counts[full_target] = deleted_counts.get(full_target, 0) + 1
                tomb = self._record_tombstone(
                    tenant_id=tenant_id,
                    target_store=full_target,
                    record=row,
                    effective_at=effective_at,
                    expires_at=expires_at,
                )
                written_tombstone_ids.append(tomb.tombstone_id)
            store_map[table] = kept_rows
        return failed_targets

    def _evaluate_backup_classes(
        self,
        tenant_id: str,
        effective_at: datetime,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        purged_indexes: list[dict[str, Any]] = []
        blocked_backups: list[dict[str, Any]] = []
        for backup in self.backups:
            if tenant_id not in backup.get("contains_tenants", []):
                continue
            b_class = backup["backup_class"]
            b_ref = _opaque_digest("backup", backup["backup_id"])
            if b_class == "mutable_backup_index":
                backup["subject_excluded_at"] = effective_at.isoformat().replace("+00:00", "Z")
                purged_indexes.append({
                    "backup_ref_sha256": b_ref,
                    "backup_class": b_class,
                    "status": "purged_from_index",
                })
            elif b_class == "immutable_worm_snapshot":
                blocked_backups.append({
                    "backup_ref_sha256": b_ref,
                    "backup_class": b_class,
                    "status": "blocked_immutable_requires_restore_reconciliation",
                    "reconciliation_mode": "tombstone_reapply_on_restore",
                    "retention_expires_at": backup["retention_expires_at"],
                })
            elif b_class == "legal_hold_backup_archive":
                blocked_backups.append({
                    "backup_ref_sha256": b_ref,
                    "backup_class": b_class,
                    "status": "blocked_active_legal_hold",
                    "reconciliation_mode": "retain_under_hold_isolation_until_hold_released",
                    "retention_expires_at": backup["retention_expires_at"],
                })
        return purged_indexes, blocked_backups

    def execute_deletion(
        self,
        principal: DeletionPrincipal,
        request: DeletionRequest,
        *,
        transient_failures: dict[str, int] | None = None,
    ) -> DeletionExecutionResult:
        """Execute the 5-phase deletion workflow with fail-closed gates."""
        history: list[str] = [DeletionState.RECEIVED.value]
        pre_sensitive = self.all_sensitive_identifiers()

        # Phase 1: Request Authentication
        try:
            self._authenticate(principal, request)
        except DeletionError as exc:
            history.append(DeletionState.REJECTED_AUTH.value)
            self.audit_logs.append({
                "event_type": "deletion.denied",
                "phase": "request_authentication",
                "reason": exc.code.value,
                "observed_at": request.requested_at,
            })
            return DeletionExecutionResult(
                final_state=DeletionState.REJECTED_AUTH,
                state_history=tuple(history),
                idempotent_replay=False,
                receipt=None,
                error=exc,
            )
        history.append(DeletionState.AUTHENTICATED.value)

        # Phase 2: Scope Verification & Idempotency
        try:
            req_at, canonical_scope, replay_receipt = self._verify_scope_and_idempotency(
                principal, request
            )
        except DeletionError as exc:
            history.append(DeletionState.REJECTED_SCOPE.value)
            self.audit_logs.append({
                "event_type": "deletion.denied",
                "phase": "scope_verification",
                "reason": exc.code.value,
                "observed_at": request.requested_at,
            })
            return DeletionExecutionResult(
                final_state=DeletionState.REJECTED_SCOPE,
                state_history=tuple(history),
                idempotent_replay=False,
                receipt=None,
                error=exc,
            )

        if replay_receipt is not None:
            history.append(DeletionState.IDEMPOTENT_REPLAY.value)
            return DeletionExecutionResult(
                final_state=DeletionState.IDEMPOTENT_REPLAY,
                state_history=tuple(history),
                idempotent_replay=True,
                receipt=replay_receipt,
                error=None,
            )
        history.append(DeletionState.SCOPE_VERIFIED.value)

        # Phase 3: Purge (install in-flight fence first, then purge stores)
        history.append(DeletionState.PURGING.value)
        expires_at = req_at + timedelta(days=self.evidence_retention_days)
        fence = DeletionFence(
            fence_id=str(
                uuid.uuid5(
                    TOMBSTONE_NAMESPACE,
                    f"fence|{request.tenant_id}|{request.scope_kind}|{request.target_id or ''}|{request.idempotency_key}",
                )
            ),
            tenant_id=request.tenant_id,
            scope_kind=request.scope_kind,
            target_id=request.target_id,
            effective_at=req_at.isoformat().replace("+00:00", "Z"),
            evidence_expires_at=expires_at.isoformat().replace("+00:00", "Z"),
        )
        self.fences.append(fence)

        failures_cfg = dict(transient_failures or {})
        attempt_tracker: dict[str, int] = {}
        deleted_counts: dict[str, int] = {}
        held_counts: dict[str, int] = {}
        blocked_holds_seen: dict[str, LegalHold] = {}
        written_tombstone_ids: list[str] = []

        def _run_purge_pass() -> list[str]:
            failed: list[str] = []
            for grp, smap in (
                ("user_data", self.user_data),
                ("derived_views", self.derived_views),
                ("async_copies", self.async_copies),
            ):
                failed.extend(
                    self._purge_store_group(
                        group_name=grp,
                        store_map=smap,
                        tenant_id=request.tenant_id,
                        scope_kind=request.scope_kind,
                        target_id=request.target_id,
                        effective_at=req_at,
                        expires_at=expires_at,
                        transient_failures=failures_cfg,
                        attempt_tracker=attempt_tracker,
                        deleted_counts=deleted_counts,
                        held_counts=held_counts,
                        blocked_holds_seen=blocked_holds_seen,
                        written_tombstone_ids=written_tombstone_ids,
                    )
                )
            return failed

        failed_targets = _run_purge_pass()
        retry_count = 0

        # Phase 4: Retry (only if purge hit transient failures)
        while failed_targets:
            if DeletionState.PURGE_PARTIAL.value not in history:
                history.append(DeletionState.PURGE_PARTIAL.value)
            if retry_count >= self.max_purge_retries:
                history.append(DeletionState.FAILED_RETRY_EXHAUSTED.value)
                err = DeletionError(
                    DeletionErrorCode.RETRY_EXHAUSTED,
                    f"retry budget ({self.max_purge_retries}) exhausted for mutable purge targets",
                )
                self.audit_logs.append({
                    "event_type": "deletion.denied",
                    "phase": "retry",
                    "reason": err.code.value,
                    "observed_at": fence.effective_at,
                })
                return DeletionExecutionResult(
                    final_state=DeletionState.FAILED_RETRY_EXHAUSTED,
                    state_history=tuple(history),
                    idempotent_replay=False,
                    receipt=None,
                    error=err,
                )
            retry_count += 1
            history.append(DeletionState.RETRYING.value)
            failed_targets = _run_purge_pass()

        history.append(DeletionState.PURGE_COMPLETE.value)

        # Evaluate backups & legal holds for explicit receipt reporting
        purged_backup_indexes, blocked_backup_classes = self._evaluate_backup_classes(
            request.tenant_id, req_at
        )
        blocked_legal_holds = [
            {
                "hold_ref_sha256": _opaque_digest("hold", hold.hold_id),
                "scope": hold.scope,
                "reason": "active_legal_hold",
                "placed_at": hold.placed_at.isoformat().replace("+00:00", "Z"),
            }
            for hold in sorted(blocked_holds_seen.values(), key=lambda h: h.hold_id)
        ]

        # Phase 5: Final Acknowledgement (verifiable, identifier-free receipt)
        unique_tombstones = sorted(set(written_tombstone_ids))
        receipt_body: dict[str, Any] = {
            "receipt_version": "1.0.0",
            "receipt_id": str(
                uuid.uuid5(
                    TOMBSTONE_NAMESPACE,
                    f"receipt|{canonical_scope}|{request.idempotency_key}",
                )
            ),
            "scope_kind": request.scope_kind,
            "request_fingerprint_sha256": _opaque_digest(
                "request", request.tenant_id, request.scope_kind, request.target_id or "", request.idempotency_key
            ),
            "tombstone_count": len(unique_tombstones),
            "tombstone_set_digest": _canonical_sha256(unique_tombstones),
            "deleted_counts": dict(sorted(deleted_counts.items())),
            "held_counts": dict(sorted(held_counts.items())),
            "purged_backup_indexes": purged_backup_indexes,
            "blocked_backup_classes": blocked_backup_classes,
            "blocked_legal_holds": blocked_legal_holds,
            "catalog_facts_deleted": 0,
            "catalog_facts_preserved": {
                "hardware_catalog": len(self.hardware_catalog),
                "software_catalog": len(self.software_catalog),
            },
            "retry_attempts_used": retry_count,
            "state_history": [*history, DeletionState.ACKNOWLEDGED.value],
            "issued_at": req_at.isoformat().replace("+00:00", "Z"),
            "evidence_expires_at": expires_at.isoformat().replace("+00:00", "Z"),
        }
        receipt_body["receipt_digest"] = _canonical_sha256(receipt_body)

        try:
            verify_receipt_redaction(
                receipt_body,
                sensitive_identifiers=[
                    *pre_sensitive,
                    principal.actor_id,
                    request.tenant_id,
                    request.target_id or "",
                ],
            )
            verify_receipt_digest(receipt_body)
        except DeletionError as exc:
            history.append(DeletionState.FAILED_RECEIPT_GENERATION.value)
            return DeletionExecutionResult(
                final_state=DeletionState.FAILED_RECEIPT_GENERATION,
                state_history=tuple(history),
                idempotent_replay=False,
                receipt=None,
                error=exc,
            )

        history.append(DeletionState.ACKNOWLEDGED.value)
        self._idempotency_registry[(request.tenant_id, request.idempotency_key)] = (
            canonical_scope,
            copy.deepcopy(receipt_body),
        )
        self.audit_logs.append({
            "event_type": "deletion.completed",
            "phase": "final_acknowledgement",
            "receipt_id": receipt_body["receipt_id"],
            "receipt_digest": receipt_body["receipt_digest"],
            "observed_at": receipt_body["issued_at"],
        })
        return DeletionExecutionResult(
            final_state=DeletionState.ACKNOWLEDGED,
            state_history=tuple(history),
            idempotent_replay=False,
            receipt=receipt_body,
            error=None,
        )

    def ingest_observation(self, record: dict[str, Any], *, ingested_at: str) -> str:
        """Accept an observation only if no active deletion fence or tombstone blocks it."""
        ing_ts = parse_utc_timestamp(ingested_at, "ingested_at")
        for fence in self.fences:
            if fence.blocks_record(record, ing_ts):
                self.audit_logs.append({
                    "event_type": "deletion.inflight_ingestion_fenced",
                    "reason": DeletionErrorCode.SUBJECT_DELETED.value,
                    "observed_at": ingested_at,
                })
                raise DeletionError(
                    DeletionErrorCode.SUBJECT_DELETED,
                    "in-flight observation rejected by active subject deletion fence",
                )
        for tomb in self.tombstones:
            exp = parse_utc_timestamp(tomb.evidence_expires_at, "tombstone.evidence_expires_at")
            if ing_ts <= exp and tomb.tenant_id == record.get("tenant_id"):
                if tomb.device_id and tomb.device_id == record.get("device_id"):
                    raise DeletionError(
                        DeletionErrorCode.SUBJECT_DELETED,
                        "in-flight observation rejected by active device deletion tombstone",
                    )
        self.user_data["raw_envelopes"].append(copy.deepcopy(record))
        return "accepted"

    def take_synthetic_backup(self, backup_id: str) -> dict[str, Any]:
        """Capture an immutable point-in-time snapshot of all stores for restore drills."""
        return copy.deepcopy({
            "backup_id": backup_id,
            "user_data": self.user_data,
            "derived_views": self.derived_views,
            "async_copies": self.async_copies,
            "hardware_catalog": self.hardware_catalog,
            "software_catalog": self.software_catalog,
        })

    def visible_inventory_summary(self) -> dict[str, Any]:
        """Summarize visible tenant/device records across user_data, views, copies, and catalogs."""
        device_ids_by_store: dict[str, list[str]] = {}
        for group_name, store_map in (
            ("user_data", self.user_data),
            ("derived_views", self.derived_views),
            ("async_copies", self.async_copies),
        ):
            for table, rows in store_map.items():
                if table == "consents":
                    ids = sorted({
                        r["device_id"]
                        for r in rows
                        if r.get("device_id") and r.get("state") == "active"
                    })
                else:
                    ids = sorted({r["device_id"] for r in rows if r.get("device_id")})
                device_ids_by_store[f"{group_name}.{table}"] = ids
        return {
            "device_ids_by_store": device_ids_by_store,
            "catalog_counts": {
                "hardware_catalog": len(self.hardware_catalog),
                "software_catalog": len(self.software_catalog),
            },
        }

    def restore_and_reconcile_snapshot(
        self,
        snapshot: dict[str, Any],
        *,
        reconcile_at: str,
        promote: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Restore a synthetic snapshot and apply tombstones/holds before visibility promotion.

        Returns ``(before_visibility, after_visibility, reconciliation_receipt)``.
        """
        rec_at = parse_utc_timestamp(reconcile_at, "reconcile_at")

        # Validate time-bound evidence window against active tombstones and backup retention
        backup_meta = next(
            (b for b in self.backups if b["backup_id"] == snapshot["backup_id"]),
            None,
        )
        if backup_meta is not None:
            bkp_exp = parse_utc_timestamp(
                backup_meta["retention_expires_at"], "backup.retention_expires_at"
            )
            if rec_at > bkp_exp:
                raise DeletionError(
                    DeletionErrorCode.EVIDENCE_EXPIRED,
                    "backup snapshot and time-bound tombstone evidence window have expired",
                )

        restored = SubjectDeletionStore(
            {
                **snapshot["user_data"],
                "derived_views": snapshot["derived_views"],
                "async_copies": snapshot["async_copies"],
                "hardware_catalog": snapshot["hardware_catalog"],
                "software_catalog": snapshot["software_catalog"],
                "backups": self.backups,
            },
            evidence_retention_days=self.evidence_retention_days,
            max_purge_retries=self.max_purge_retries,
        )
        restored.legal_holds = copy.deepcopy(self.legal_holds)
        restored.tombstones = copy.deepcopy(self.tombstones)
        restored.fences = copy.deepcopy(self.fences)

        before_visibility = restored.visible_inventory_summary()

        if not promote:
            raise DeletionError(
                DeletionErrorCode.UNRECONCILED_RESTORE,
                "unreconciled snapshot cannot be promoted for tenant visibility",
            )

        removed_count = 0
        held_count = 0
        kept_count = 0
        removed_by_store: dict[str, int] = {}
        held_by_store: dict[str, int] = {}
        kept_by_store: dict[str, int] = {}

        def _tombstone_covers(record: dict[str, Any]) -> bool:
            for tomb in restored.tombstones:
                eff = parse_utc_timestamp(tomb.effective_at, "tombstone.effective_at")
                exp = parse_utc_timestamp(tomb.evidence_expires_at, "tombstone.evidence_expires_at")
                if not (eff <= rec_at <= exp):
                    continue
                if tomb.tenant_id != record.get("tenant_id"):
                    continue
                if tomb.record_id == record.get("record_id"):
                    return True
                if tomb.device_id and tomb.device_id == record.get("device_id"):
                    return True
                if tomb.subject_id and tomb.subject_id == record.get("subject_id"):
                    return True
            for fence in restored.fences:
                if fence.blocks_record(record, rec_at):
                    return True
            return False

        for group_name, store_map in (
            ("user_data", restored.user_data),
            ("derived_views", restored.derived_views),
            ("async_copies", restored.async_copies),
        ):
            for table, rows in store_map.items():
                full_target = f"{group_name}.{table}"
                next_rows: list[dict[str, Any]] = []
                for row in rows:
                    if not _tombstone_covers(row):
                        next_rows.append(row)
                        kept_count += 1
                        kept_by_store[full_target] = kept_by_store.get(full_target, 0) + 1
                        continue
                    if restored._is_held(row, rec_at):
                        next_rows.append(row)
                        held_count += 1
                        held_by_store[full_target] = held_by_store.get(full_target, 0) + 1
                        continue
                    removed_count += 1
                    removed_by_store[full_target] = removed_by_store.get(full_target, 0) + 1
                store_map[table] = next_rows

        after_visibility = restored.visible_inventory_summary()

        receipt: dict[str, Any] = {
            "receipt_version": "1.0.0",
            "receipt_kind": "restore_reconciliation",
            "backup_ref_sha256": _opaque_digest("backup", snapshot["backup_id"]),
            "reconciled_at": rec_at.isoformat().replace("+00:00", "Z"),
            "removed_count": removed_count,
            "held_count": held_count,
            "kept_count": kept_count,
            "removed_by_store": dict(sorted(removed_by_store.items())),
            "held_by_store": dict(sorted(held_by_store.items())),
            "kept_by_store": dict(sorted(kept_by_store.items())),
            "catalog_facts_preserved": {
                "hardware_catalog": len(restored.hardware_catalog),
                "software_catalog": len(restored.software_catalog),
            },
            "promotable": True,
        }
        receipt["receipt_digest"] = _canonical_sha256(receipt)
        verify_receipt_redaction(
            receipt,
            sensitive_identifiers=self.all_sensitive_identifiers(),
        )
        verify_receipt_digest(receipt)
        return before_visibility, after_visibility, receipt


# ------------------------------------------------------------------ doc-sync

def _extract_marked_table(doc_text: str, marker: str) -> list[dict[str, str]]:
    pattern = re.compile(
        rf"<!--\s*BEGIN\s+{re.escape(marker)}\s*-->(.*?)<!--\s*END\s+{re.escape(marker)}\s*-->",
        re.DOTALL,
    )
    match = pattern.search(doc_text)
    if match is None:
        raise ValueError(f"missing marker block '{marker}' in doc")
    lines = [
        line.strip()
        for line in match.group(1).splitlines()
        if line.strip().startswith("|")
    ]
    if len(lines) < 3:
        raise ValueError(f"marker block '{marker}' has incomplete markdown table")
    headers = [cell.strip().strip("`") for cell in lines[0].strip("|").split("|")]
    rows: list[dict[str, str]] = []
    for raw_line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in raw_line.strip("|").split("|")]
        if len(cells) != len(headers):
            raise ValueError(f"row width mismatch in '{marker}': {raw_line}")
        rows.append(dict(zip(headers, cells)))
    return rows


def parse_state_machine_from_doc(doc_text: str) -> list[dict[str, Any]]:
    rows = _extract_marked_table(doc_text, "state-machine")
    return [
        {
            "phase": row["Phase"],
            "entry_state": row["Entry State"],
            "success_state": row["Success State"],
            "failure_state": row["Failure State"],
            "rejection_codes": [c.strip() for c in row["Rejection Codes"].split(",") if c.strip()],
            "mutates_subject_data": row["Mutates Subject Data"].lower() == "true",
        }
        for row in rows
    ]


def parse_storage_targets_from_doc(doc_text: str) -> list[dict[str, str]]:
    rows = _extract_marked_table(doc_text, "storage-targets")
    return [
        {
            "target_store": row["Target Store"],
            "collection": row["Collection"],
            "kind": row["Kind"],
            "action_on_subject_deletion": row["Deletion Action"],
            "preserves_on_deletion": row["Preserved On Deletion"],
        }
        for row in rows
    ]


def parse_backup_hold_classes_from_doc(doc_text: str) -> list[dict[str, Any]]:
    rows = _extract_marked_table(doc_text, "backup-hold-classes")
    return [
        {
            "backup_class": row["Backup / Hold Class"],
            "in_place_purge_supported": row["In-Place Purge Supported"].lower() == "true",
            "receipt_reporting_status": row["Receipt Reporting Status"],
            "restore_behavior": row["Restore Behavior"],
            "requires_explicit_receipt_flag": row["Explicit Receipt Flag"].lower() == "true",
        }
        for row in rows
    ]
