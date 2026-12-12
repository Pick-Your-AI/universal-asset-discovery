"""Asynchronous dual-authorized raw evidence export runtime (H_UNRESOLVED_RAW_EXPORT).

Implements ``PATH-08-ASYNC-RAW-EXPORT`` / ``H_UNRESOLVED_RAW_EXPORT``:
- Dual-authorized ``(tenant_id, subject_id)`` verification requiring
  ``InteractiveUserPrincipal`` with ``privacy:export`` scope, strict UUID
  validation, and non-empty ``subject_id`` (collector credentials, missing
  ``subject_id``, and missing scope fail closed with ``403 UAD_AUTH_FORBIDDEN``).
- Synchronous raw read refusal (``include_raw=true`` / ``synchronous=true`` ->
  ``403 UAD_AUTH_FORBIDDEN`` matching ``e13-08``).
- Async-only raw access: ``submit_export_job`` is the only public export entry
  point and returns a queueable ``RawExportJob`` with no rows. Raw rows are read
  only by a separate ``RawExportWorker``, and the HTTP-facing service holds no
  reference to it, so no method on ``AsyncRawExportService`` can return raw rows.
- Bounded exports enforcing ``HARD_ROW_CAP = 10000`` (``1 <= limit <= 10000``)
  and HMAC-SHA256 signed keyset cursors bound to ``(tenant_id, subject_id, target)``.
- Subject-scoped reads: the opaque IdP ``subject_id`` is mapped onto a member
  UUID with the same rule as ``PgMembershipStore`` (``subject_member_map``, else
  the subject itself when it is a UUID), and every query is restricted to the
  devices where that member holds an active ``primary_user`` association in
  ``user_data.device_associations``, and to rows ingested (server time) at or
  after the start of that association. Only the current association counts. Shared-user and administrator associations grant no raw
  rows, and rows from an earlier user of the device stay out, so neither a
  co-user nor a later owner receives another member's data.
  A device filter outside that set is rejected, and a subject with no mapping or
  no active association fails closed instead of falling back to a tenant-wide scan.
- Strict PostgreSQL role isolation:
  - ``user_data.raw_envelopes`` read strictly under
    ``SET LOCAL ROLE uad_raw_envelope_reader`` + ``set_config('uad.tenant_id', ..., true)``.
  - ``user_data.raw_observations`` read strictly under
    ``SET LOCAL ROLE uad_raw_reader`` + ``set_config('uad.tenant_id', ..., true)``.
- Deterministic SHA-256 checksummed async export receipts that record the applied
  scope, and scrubbed audit records + low-cardinality counters (zero raw payloads
  or secrets in errors/logs).

Pure Python 3.12+ stdlib + lazy ``psycopg`` (never required for offline tests).
"""
from __future__ import annotations

import base64
from collections import defaultdict
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Iterator
import uuid

from services.api.architecture.contracts import (
    ContractValidationError,
    CursorPosition,
    build_problem_document,
    decode_cursor,
    encode_cursor,
    new_request_id,
    validate_problem_document,
    validate_request_id,
)
from services.api.auth.identity.models import InteractiveUserPrincipal
from services.api.isolation.tenant.tenant_export import (
    DEFAULT_MAX_ROWS,
    HARD_ROW_CAP,
    ExportSpec,
    build_bounded_export,
)
from services.api.isolation.tenant.tenant_scope import (
    ScopeError,
    TenantScope,
    assert_client_tenant_matches,
)
from services.pg.connection import (
    PgTxManager,
    ensure_utc_datetime,
    validate_tenant_id,
    validate_uuid,
)

HOP_ID = "H_UNRESOLVED_RAW_EXPORT"
PATH_ID = "PATH-08-ASYNC-RAW-EXPORT"
CONTROL_OWNER = "Data Platform Owner"
REQUIRED_SCOPE = "privacy:export"

RAW_ENVELOPE_READER_ROLE = "uad_raw_envelope_reader"
RAW_OBSERVATION_READER_ROLE = "uad_raw_reader"
TARGET_RAW_ENVELOPES = "raw_envelopes"
TARGET_RAW_OBSERVATIONS = "raw_observations"
ALLOWED_TARGETS: frozenset[str] = frozenset({TARGET_RAW_ENVELOPES, TARGET_RAW_OBSERVATIONS})

#: Rows must come from a scoped device and be ingested at or after the start
#: of the subject's active ``primary_user`` association on that device. The
#: window uses the server-assigned ``ingested_at``: ``observed_at`` is
#: device-reported and unbounded (#251), so it never decides access.
SCOPED_WINDOW_CLAUSE = (
    "EXISTS (SELECT 1 FROM unnest(%s::uuid[], %s::timestamptz[]) AS w(d, since)"
    " WHERE w.d = device_id AND ingested_at >= w.since)"
)

#: Export scope label recorded in every receipt.
SCOPE_ASSOCIATED_DEVICES = "subject_primary_user_devices"

FORBIDDEN_SYNCHRONOUS_RAW_PARAMS: frozenset[str] = frozenset(
    {"include_raw", "raw_value", "raw", "raw_payload", "execute", "run", "refresh"}
)
_TRUTHY_STRINGS: frozenset[str] = frozenset({"1", "true", "yes", "on"})

_RAW_EXPORT_NS = uuid.UUID("7c2a9b1e-4d5f-4a8c-9e12-202612080001")
_MAX_AUDIT_REASON_LEN = 120
_MAX_METRIC_SERIES = 256
_ALLOWED_OUTCOMES: frozenset[str] = frozenset({"completed", "queued", "denied", "failed"})
_ALLOWED_TARGETS_LABEL: frozenset[str] = frozenset({TARGET_RAW_ENVELOPES, TARGET_RAW_OBSERVATIONS, "unknown"})
_ALLOWED_ERROR_CODES: frozenset[str] = frozenset(
    {
        "NONE",
        "UAD_AUTH_UNAUTHENTICATED",
        "UAD_AUTH_FORBIDDEN",
        "UAD_AUTH_TENANT_MISMATCH",
        "UAD_REQ_INVALID_FORMAT",
        "UAD_REQ_INVALID_CURSOR",
        "UAD_DEPENDENCY_UNAVAILABLE",
    }
)
_FORBIDDEN_LABEL_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "tenant",
        "subject_id",
        "user_id",
        "device_id",
        "device_uuid",
        "envelope_id",
        "receipt_id",
        "job_id",
        "request_id",
        "raw_value",
        "raw_payload",
    }
)
_SCRUB_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization|bearer)\b\s*[:=]?\s*\S+"), r"\1=<redacted>"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<email>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (re.compile(r"\b(?:sha256:)?[0-9a-fA-F]{32,}\b"), "<digest>"),
)
_IDENTIFYING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    re.compile(r"@[A-Za-z0-9.-]+\."),
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    re.compile(r"[0-9a-fA-F]{32,}"),
)


def scrub_text(text: str) -> str:
    """Scrub identifiers, digests, and credential assignments from internal audit/log text."""
    cleaned = str(text).replace("\r", " ").replace("\n", " ")
    for pattern, replacement in _SCRUB_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned[:_MAX_AUDIT_REASON_LEN]


def _pseudonym(prefix: str, value: str | None) -> str:
    if not value:
        return f"{prefix}:anonymous"
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{digest}"


def _utc_iso(dt: datetime | str | float | int | None) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, str):
        return dt
    normalized = ensure_utc_datetime(dt)
    return normalized.isoformat().replace("+00:00", "Z")


def _parse_iso_ts(dt: datetime | str) -> datetime:
    if isinstance(dt, datetime):
        return ensure_utc_datetime(dt)
    if isinstance(dt, str):
        normalized = dt[:-1] + "+00:00" if dt.endswith("Z") else dt
        parsed = datetime.fromisoformat(normalized)
        return ensure_utc_datetime(parsed)
    raise ValueError("timestamp must be datetime or ISO-8601 string")


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _is_truthy_param(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in _TRUTHY_STRINGS
    return bool(value)


class RawExportError(Exception):
    """Non-leaking error raised on auth, boundary, bound, or cursor failures."""

    def __init__(
        self,
        error_code: str,
        audit_reason: str,
        *,
        http_status: int | None = None,
    ) -> None:
        status_map = {
            "UAD_AUTH_UNAUTHENTICATED": 401,
            "UAD_AUTH_FORBIDDEN": 403,
            "UAD_AUTH_TENANT_MISMATCH": 403,
            "UAD_REQ_INVALID_FORMAT": 400,
            "UAD_REQ_INVALID_CURSOR": 400,
            "UAD_DEPENDENCY_UNAVAILABLE": 503,
        }
        self.error_code = error_code
        self.code = error_code
        self.http_status = http_status if http_status is not None else status_map.get(error_code, 403)
        self.audit_reason = scrub_text(audit_reason)
        super().__init__(error_code)

    def to_problem(self, request_id: str, *, instance: str | None = None) -> dict[str, Any]:
        """Render a canonical RFC 9457 problem document with empty details and zero leaks."""
        try:
            valid_req_id = validate_request_id(request_id)
        except ContractValidationError:
            valid_req_id = new_request_id()
        doc = build_problem_document(
            request_id=valid_req_id,
            code=self.error_code,
            details={},
            instance=instance,
        )
        return validate_problem_document(doc).to_dict()


def assert_no_synchronous_raw_read(
    *,
    query_params: Mapping[str, Any] | None = None,
    include_raw: Any = False,
    synchronous: bool = False,
) -> None:
    """Enforce e13-08 raw evidence separation: synchronous raw reads are refused 403."""
    if synchronous:
        raise RawExportError("UAD_AUTH_FORBIDDEN", "synchronous_raw_export_forbidden")
    if _is_truthy_param(include_raw):
        raise RawExportError("UAD_AUTH_FORBIDDEN", "include_raw_synchronous_read_forbidden")
    if query_params:
        for raw_k, raw_v in query_params.items():
            key = str(raw_k).strip().lower()
            if key in FORBIDDEN_SYNCHRONOUS_RAW_PARAMS and _is_truthy_param(raw_v):
                raise RawExportError("UAD_AUTH_FORBIDDEN", f"forbidden_sync_raw_param_{key}")


@dataclass(frozen=True)
class RawExportRequest:
    """Input request for an asynchronous bounded raw export."""

    tenant_id: str | None = None
    subject_id: str | None = None
    device_id: str | None = None
    limit: int = DEFAULT_MAX_ROWS
    cursor: str | None = None
    target: str = TARGET_RAW_ENVELOPES
    include_raw: bool = False
    synchronous: bool = False
    request_id: str | None = None


def _actor_category_for(principal: Any) -> str:
    if isinstance(principal, InteractiveUserPrincipal):
        return "interactive_user"
    if principal is None:
        return "unauthenticated"
    return "collector_or_other"


@dataclass(frozen=True)
class AuthorizedExportContext:
    """Verified dual-auth (tenant_id, subject_id) context and bounded export plan."""

    tenant_id: str
    subject_id: str
    scope: TenantScope
    target: str
    role: str
    limit: int
    device_id: str | None
    cursor: str | None
    cursor_ingested_at: str | None
    cursor_envelope_id: str | None
    request_id: str
    actor_category: str = "interactive_user"
    member_id: str | None = None


@dataclass(frozen=True)
class RawExportJob:
    """Queued async raw export job bound to verified (tenant_id, subject_id)."""

    job_id: str
    context: AuthorizedExportContext
    created_at: str
    status: str = "queued"


@dataclass(frozen=True)
class RawExportReceipt:
    """Deterministic SHA-256 checksummed receipt without raw payload or identity leaks."""

    receipt_version: str
    hop_id: str
    path_id: str
    job_id: str
    request_id: str
    status: str
    target: str
    row_count: int
    hard_row_cap: int
    manifest_sha256: str
    receipt_digest: str
    cursor: str | None
    next_cursor: str | None
    observed_at_range: dict[str, str] | None
    ingested_at_range: dict[str, str] | None
    exported_at: str
    applied_scope: str = SCOPE_ASSOCIATED_DEVICES
    scoped_device_ids: tuple[str, ...] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_version": self.receipt_version,
            "hop_id": self.hop_id,
            "path_id": self.path_id,
            "job_id": self.job_id,
            "request_id": self.request_id,
            "status": self.status,
            "target": self.target,
            "row_count": self.row_count,
            "hard_row_cap": self.hard_row_cap,
            "manifest_sha256": self.manifest_sha256,
            "receipt_digest": self.receipt_digest,
            "cursor": self.cursor,
            "next_cursor": self.next_cursor,
            "observed_at_range": self.observed_at_range,
            "ingested_at_range": self.ingested_at_range,
            "exported_at": self.exported_at,
            "applied_scope": self.applied_scope,
            "scoped_device_ids": list(self.scoped_device_ids) if self.scoped_device_ids is not None else None,
        }


@dataclass(frozen=True)
class RawExportResult:
    """Completed async export result containing receipt, rows, and scrubbed audit event."""

    job_id: str
    receipt: RawExportReceipt
    items: tuple[dict[str, Any], ...]
    audit_record: dict[str, Any]


class RawExportMetrics:
    """Low-cardinality metrics for async raw export operations."""

    def __init__(self) -> None:
        self.counters: dict[tuple[str, tuple[tuple[str, str], ...]], int] = defaultdict(int)
        self.overflow = 0

    def record(self, *, outcome: str, target: str, error_code: str = "NONE") -> None:
        clean_outcome = outcome if outcome in _ALLOWED_OUTCOMES else "failed"
        clean_target = target if target in _ALLOWED_TARGETS_LABEL else "unknown"
        clean_code = error_code if error_code in _ALLOWED_ERROR_CODES else "UAD_AUTH_FORBIDDEN"
        labels = (("error_code", clean_code), ("outcome", clean_outcome), ("target", clean_target))
        key = ("uad_raw_export_jobs_total", labels)
        if key not in self.counters and len(self.counters) >= _MAX_METRIC_SERIES:
            self.overflow += 1
            return
        self.counters[key] += 1

    def count(self, **labels: str) -> int:
        return sum(
            val
            for (_name, lbls), val in self.counters.items()
            if all(dict(lbls).get(k) == v for k, v in labels.items())
        )

    def snapshot(self) -> dict[str, Any]:
        return {
            "counters": [
                {"name": name, "labels": dict(labels), "value": value}
                for (name, labels), value in sorted(self.counters.items())
            ],
            "series_count": len(self.counters),
            "series_overflow": self.overflow,
        }

    def validate(self) -> list[str]:
        violations: list[str] = []
        for item in self.snapshot()["counters"]:
            for key, val in item["labels"].items():
                if key.lower() in _FORBIDDEN_LABEL_KEYS:
                    violations.append(f"forbidden label key {key!r}")
                for pat in _IDENTIFYING_PATTERNS:
                    if pat.search(str(val)):
                        violations.append(f"identifying value in label {key!r}")
        return violations


class AsyncRawExportService:
    """Control owner for PATH-08-ASYNC-RAW-EXPORT / H_UNRESOLVED_RAW_EXPORT."""

    def __init__(
        self,
        tx_manager: PgTxManager,
        *,
        cursor_secret: bytes | None = None,
        clock: Callable[[], datetime] | None = None,
        audit_sink: list[dict[str, Any]] | Callable[[Mapping[str, Any]], None] | None = None,
        export_frozen_check: Callable[[str], bool] | None = None,
        consent_check: Callable[[str, str], bool] | None = None,
        subject_member_map: Mapping[str, str] | None = None,
        metrics: RawExportMetrics | None = None,
    ) -> None:
        if cursor_secret is not None and (not isinstance(cursor_secret, bytes) or len(cursor_secret) < 32):
            raise ValueError("cursor_secret must be bytes of at least 32 bytes")
        self.tx_manager = tx_manager
        self._cursor_secret = cursor_secret or secrets.token_bytes(32)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._audit_sink = audit_sink if audit_sink is not None else []
        self._export_frozen_check = export_frozen_check
        self._consent_check = consent_check
        # ``subject_id`` is the opaque IdP subject; members are keyed by UUID.
        self._subject_member_map = dict(subject_member_map or {})
        self.metrics = metrics or RawExportMetrics()

    def _emit_audit(self, event: dict[str, Any]) -> None:
        if callable(self._audit_sink):
            self._audit_sink(event)
        else:
            self._audit_sink.append(event)

    def _build_audit_record(
        self,
        *,
        event_type: str,
        outcome: str,
        request_id: str,
        principal: Any,
        tenant_id: str | None,
        subject_id: str | None,
        target: str,
        row_count: int = 0,
        manifest_sha256: str | None = None,
        denial_reason: str | None = None,
        actor_category: str | None = None,
        scope: str | None = None,
        scoped_device_count: int | None = None,
        recorded_at: str,
    ) -> dict[str, Any]:
        resolved_actor_category = actor_category if actor_category is not None else _actor_category_for(principal)
        metadata: dict[str, Any] = {
            "hop_id": HOP_ID,
            "path_id": PATH_ID,
            "target": target,
            "row_count": row_count,
        }
        if scope is not None:
            metadata["applied_scope"] = scope
        if scoped_device_count is not None:
            metadata["scoped_device_count"] = scoped_device_count
        if manifest_sha256 is not None:
            metadata["manifest_sha256"] = manifest_sha256
        if denial_reason is not None:
            metadata["denial_reason"] = scrub_text(denial_reason)
        event = {
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "actor_category": resolved_actor_category,
            "actor_id": _pseudonym("subj", subject_id),
            "tenant_scope": _pseudonym("tenant", tenant_id),
            "outcome": outcome,
            "correlation_id": request_id,
            "recorded_at": recorded_at,
            "metadata": metadata,
        }
        self._emit_audit(event)
        return event

    @contextmanager
    def _role_transaction(self, role_name: str, tenant_id: str) -> Iterator[Any]:
        tid = validate_tenant_id(tenant_id)
        if role_name not in {RAW_ENVELOPE_READER_ROLE, RAW_OBSERVATION_READER_ROLE}:
            raise RawExportError("UAD_AUTH_FORBIDDEN", "disallowed_raw_export_role")
        acquire = getattr(self.tx_manager, "connection", None) or getattr(
            self.tx_manager, "_acquire_connection", None
        )
        if acquire is None:
            raise RawExportError("UAD_DEPENDENCY_UNAVAILABLE", "tx_manager_missing_connection_acquirer")
        with acquire() as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(f"SET LOCAL ROLE {role_name}")
                    cur.execute("SELECT set_config('uad.tenant_id', %s, true)", (tid,))
                yield conn

    def _resolve_request_id(self, raw_request_id: str | None) -> str:
        if raw_request_id is None:
            return new_request_id()
        try:
            return validate_request_id(raw_request_id)
        except ContractValidationError as exc:
            raise RawExportError("UAD_REQ_INVALID_FORMAT", "invalid_request_id") from exc

    def _authorize_internal(
        self,
        principal: Any,
        request: RawExportRequest,
        *,
        query_params: Mapping[str, Any] | None = None,
    ) -> AuthorizedExportContext:
        req_id = self._resolve_request_id(request.request_id)
        now = ensure_utc_datetime(self.clock())
        now_ts = int(now.timestamp())
        target = request.target if request.target in ALLOWED_TARGETS else "unknown"

        try:
            assert_no_synchronous_raw_read(
                query_params=query_params,
                include_raw=request.include_raw,
                synchronous=request.synchronous,
            )
            if principal is None:
                raise RawExportError("UAD_AUTH_UNAUTHENTICATED", "missing_principal")
            if not isinstance(principal, InteractiveUserPrincipal):
                raise RawExportError("UAD_AUTH_FORBIDDEN", "non_interactive_principal_forbidden")

            subject_id = getattr(principal, "subject_id", None)
            if not isinstance(subject_id, str) or not subject_id.strip():
                raise RawExportError("UAD_AUTH_FORBIDDEN", "missing_subject_id")
            if request.subject_id is not None and request.subject_id != subject_id:
                raise RawExportError("UAD_AUTH_FORBIDDEN", "subject_id_mismatch")

            if REQUIRED_SCOPE not in getattr(principal, "scopes", frozenset()):
                raise RawExportError("UAD_AUTH_FORBIDDEN", "missing_privacy_export_scope")

            try:
                scope = TenantScope.from_principal(principal)
            except ScopeError as exc:
                raise RawExportError("UAD_AUTH_FORBIDDEN", exc.audit_reason) from exc

            try:
                assert_client_tenant_matches(scope, request.tenant_id)
            except ScopeError as exc:
                raise RawExportError("UAD_AUTH_TENANT_MISMATCH", exc.audit_reason) from exc

            if request.target not in ALLOWED_TARGETS:
                raise RawExportError("UAD_REQ_INVALID_FORMAT", "unsupported_export_target")

            device_id: str | None = None
            if request.device_id is not None:
                try:
                    device_id = validate_uuid(request.device_id, field_name="device_id")
                except ValueError as exc:
                    raise RawExportError("UAD_REQ_INVALID_FORMAT", "invalid_device_id_uuid") from exc

            if isinstance(request.limit, bool) or not isinstance(request.limit, int):
                raise RawExportError("UAD_REQ_INVALID_FORMAT", "export_limit_must_be_int")

            try:
                build_bounded_export(
                    scope=scope,
                    spec=ExportSpec(
                        page_size=request.limit,
                        cursor=request.cursor,
                        tenant_id=request.tenant_id,
                    ),
                    request_id=req_id,
                )
            except ScopeError as exc:
                raise RawExportError(exc.code, exc.audit_reason) from exc

            if self._export_frozen_check is not None and self._export_frozen_check(scope.tenant_id):
                raise RawExportError("UAD_AUTH_FORBIDDEN", "tenant_exports_frozen")
            if self._consent_check is not None and not self._consent_check(scope.tenant_id, subject_id):
                raise RawExportError("UAD_AUTH_FORBIDDEN", "consent_withdrawn_or_fenced")

            cursor_ingested_at: str | None = None
            cursor_envelope_id: str | None = None
            cursor_resource = f"raw_export:{request.target}:{subject_id}:{device_id or '*'}"
            if request.cursor is not None:
                try:
                    pos = decode_cursor(
                        request.cursor,
                        self._cursor_secret,
                        resource=cursor_resource,
                        tenant_id=scope.tenant_id,
                        now=now_ts,
                    )
                except ContractValidationError as exc:
                    raise RawExportError(
                        "UAD_REQ_INVALID_CURSOR",
                        f"invalid_or_cross_scope_cursor:{exc.code}",
                    ) from exc
                if "|" not in pos.last_key:
                    raise RawExportError("UAD_REQ_INVALID_CURSOR", "malformed_cursor_last_key")
                raw_ts, raw_eid = pos.last_key.split("|", 1)
                try:
                    _parse_iso_ts(raw_ts)
                    cursor_envelope_id = validate_uuid(raw_eid, field_name="envelope_id")
                    cursor_ingested_at = raw_ts
                except ValueError as exc:
                    raise RawExportError("UAD_REQ_INVALID_CURSOR", "invalid_cursor_position") from exc

            role = (
                RAW_ENVELOPE_READER_ROLE
                if request.target == TARGET_RAW_ENVELOPES
                else RAW_OBSERVATION_READER_ROLE
            )
            return AuthorizedExportContext(
                tenant_id=scope.tenant_id,
                subject_id=subject_id,
                scope=scope,
                target=request.target,
                role=role,
                limit=request.limit,
                device_id=device_id,
                cursor=request.cursor,
                cursor_ingested_at=cursor_ingested_at,
                cursor_envelope_id=cursor_envelope_id,
                request_id=req_id,
                actor_category=_actor_category_for(principal),
                member_id=self._resolve_member_id(subject_id),
            )
        except RawExportError as exc:
            self.metrics.record(outcome="denied", target=target, error_code=exc.error_code)
            self._build_audit_record(
                event_type="raw_export.denied",
                outcome="denied",
                request_id=req_id,
                principal=principal,
                tenant_id=getattr(principal, "tenant_id", None) if principal is not None else None,
                subject_id=getattr(principal, "subject_id", None) if principal is not None else None,
                target=target,
                denial_reason=exc.audit_reason,
                recorded_at=now.isoformat().replace("+00:00", "Z"),
            )
            raise

    def authorize_export(
        self,
        principal: Any,
        request: RawExportRequest,
        *,
        query_params: Mapping[str, Any] | None = None,
    ) -> AuthorizedExportContext:
        """Verify dual-auth (tenant_id, subject_id), bounds, and synchronous-raw refusal."""
        return self._authorize_internal(principal, request, query_params=query_params)

    def submit_export_job(
        self,
        principal: Any,
        request: RawExportRequest,
        *,
        query_params: Mapping[str, Any] | None = None,
    ) -> RawExportJob:
        """Create a tenant- and subject-bound async raw export job."""
        return self._queue_job(self._authorize_internal(principal, request, query_params=query_params))

    def _queue_job(self, ctx: AuthorizedExportContext) -> RawExportJob:
        now_iso = ensure_utc_datetime(self.clock()).isoformat().replace("+00:00", "Z")
        job_seed = (
            f"{ctx.tenant_id}:{ctx.subject_id}:{ctx.request_id}:{ctx.target}:"
            f"{ctx.device_id or ''}:{ctx.cursor or ''}:{ctx.limit}"
        )
        job_id = str(uuid.uuid5(_RAW_EXPORT_NS, job_seed))
        self.metrics.record(outcome="queued", target=ctx.target)
        return RawExportJob(job_id=job_id, context=ctx, created_at=now_iso, status="queued")

    def _resolve_member_id(self, subject_id: str) -> str | None:
        """Map the opaque IdP subject onto ``user_data.tenant_members.member_id``.

        E13-02 builds ``principal_id = "user:<subject>"`` while members are keyed
        by a bare UUID. The rule matches ``PgMembershipStore.lookup``: the
        configured ``subject_member_map`` first (pass
        ``PgMembershipStore.subject_uuid_map`` so both share one source of truth),
        else the subject itself when it is a member UUID. Anything else is
        ``None`` and fails closed before any raw read.
        """
        mapped = self._subject_member_map.get(subject_id, subject_id)
        try:
            return validate_uuid(mapped, field_name="member_id")
        except ValueError:
            return None


class RawExportWorker:
    """Async worker that executes submitted raw export jobs (the only raw reader).

    Holds the HTTP-facing ``AsyncRawExportService`` for authorization, cursor
    signing, metrics and audit, and exposes the one public ``run_job`` entry
    point. ``AsyncRawExportService`` has no reference back to a worker, so no
    service method (and therefore no HTTP handler holding only the service) can
    read raw rows.
    """

    def __init__(self, service: AsyncRawExportService) -> None:
        if not isinstance(service, AsyncRawExportService):
            raise TypeError("RawExportWorker requires an AsyncRawExportService")
        self._service = service

    def submit_job(
        self,
        principal: Any,
        request: RawExportRequest,
        *,
        query_params: Mapping[str, Any] | None = None,
    ) -> RawExportJob:
        """Authorize a request and queue it for later worker execution."""
        return self._service.submit_export_job(principal, request, query_params=query_params)

    def run_job(self, job: RawExportJob) -> RawExportResult:
        """Execute a submitted job under the strict PostgreSQL raw-reader role."""
        service = self._service
        if not isinstance(job, RawExportJob) or not isinstance(job.context, AuthorizedExportContext):
            raise RawExportError("UAD_AUTH_FORBIDDEN", "unbound_export_job")
        ctx = job.context
        if ctx.limit <= 0 or ctx.limit > HARD_ROW_CAP:
            raise RawExportError("UAD_REQ_INVALID_FORMAT", "export_bound_exceeded")

        scoped_windows = self._resolve_scoped_device_ids(ctx)
        scoped_device_ids = tuple(device for device, _ in scoped_windows)
        raw_rows = self._query_rows(ctx, scoped_windows)
        has_more = len(raw_rows) > ctx.limit
        page_rows = raw_rows[: ctx.limit]

        now = ensure_utc_datetime(service.clock())
        now_iso = now.isoformat().replace("+00:00", "Z")
        next_cursor: str | None = None
        if has_more and page_rows:
            last = page_rows[-1]
            last_key = f"{last['ingested_at']}|{last['envelope_id']}"
            next_cursor = encode_cursor(
                CursorPosition(
                    resource=f"raw_export:{ctx.target}:{ctx.subject_id}:{ctx.device_id or '*'}",
                    tenant_id=ctx.tenant_id,
                    last_key=last_key,
                    direction="next",
                    issued_at=int(now.timestamp()),
                ),
                service._cursor_secret,
            )

        obs_times = [row["observed_at"] for row in page_rows if row.get("observed_at")]
        ing_times = [row["ingested_at"] for row in page_rows if row.get("ingested_at")]
        observed_range = {"min": min(obs_times), "max": max(obs_times)} if obs_times else None
        ingested_range = {"min": min(ing_times), "max": max(ing_times)} if ing_times else None

        manifest_sha256 = _canonical_sha256(
            {
                "job_id": job.job_id,
                "target": ctx.target,
                "items": page_rows,
                "next_cursor": next_cursor,
            }
        )
        receipt_body = {
            "receipt_version": "1.0.0",
            "hop_id": HOP_ID,
            "path_id": PATH_ID,
            "job_id": job.job_id,
            "request_id": ctx.request_id,
            "status": "completed",
            "target": ctx.target,
            "row_count": len(page_rows),
            "hard_row_cap": HARD_ROW_CAP,
            "manifest_sha256": manifest_sha256,
            "cursor": ctx.cursor,
            "next_cursor": next_cursor,
            "observed_at_range": observed_range,
            "ingested_at_range": ingested_range,
            "exported_at": now_iso,
            "applied_scope": SCOPE_ASSOCIATED_DEVICES,
            "scoped_device_ids": scoped_device_ids,
        }
        # The digest covers every reported field, the scope and device set
        # included, so a receipt with a widened scope does not verify.
        receipt_digest = "sha256:" + _canonical_sha256(receipt_body)
        receipt = RawExportReceipt(**receipt_body, receipt_digest=receipt_digest)

        service.metrics.record(outcome="completed", target=ctx.target)
        audit_record = service._build_audit_record(
            event_type="raw_export.completed",
            outcome="allowed",
            request_id=ctx.request_id,
            principal=None,
            actor_category=ctx.actor_category,
            tenant_id=ctx.tenant_id,
            subject_id=ctx.subject_id,
            target=ctx.target,
            row_count=len(page_rows),
            manifest_sha256=manifest_sha256,
            scope=SCOPE_ASSOCIATED_DEVICES,
            scoped_device_count=len(scoped_device_ids),
            recorded_at=now_iso,
        )
        return RawExportResult(
            job_id=job.job_id,
            receipt=receipt,
            items=tuple(page_rows),
            audit_record=audit_record,
        )

    def _resolve_scoped_device_ids(self, ctx: AuthorizedExportContext) -> tuple[tuple[str, Any], ...]:
        """Return ``(device_id, since)`` for the subject's ``primary_user`` devices, or fail closed.

        ``since`` is the start of the active association: rows ingested before it
        belong to an earlier user of the device and are never exported. A
        requested ``device_id`` outside the association set is rejected, and a
        subject with no association fails closed rather than widening to the tenant.
        """
        if ctx.member_id is None:
            raise RawExportError("UAD_AUTH_FORBIDDEN", "subject_not_bound_to_member")
        with self._service._role_transaction(RAW_ENVELOPE_READER_ROLE, ctx.tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT a.device_id::text, a.effective_from
                      FROM user_data.device_associations AS a
                      JOIN user_data.tenant_members AS m
                        ON m.tenant_id = a.tenant_id AND m.member_id = a.member_id
                     WHERE a.tenant_id = %s::uuid
                       AND a.member_id = %s::uuid
                       AND a.role = 'primary_user'
                       AND a.effective_from <= now()
                       AND (m.effective_to IS NULL OR m.effective_to > now())
                       AND (a.effective_to IS NULL OR a.effective_to > now())
                     ORDER BY a.device_id
                    """,
                    (ctx.tenant_id, ctx.member_id),
                )
                since_by_device: dict[str, Any] = {}
                for row in cur.fetchall():
                    device = str(row[0])
                    # One active primary_user per device (exclusion constraint);
                    # keep the latest start if rows ever overlap.
                    if device not in since_by_device or row[1] > since_by_device[device]:
                        since_by_device[device] = row[1]
        if not since_by_device:
            raise RawExportError("UAD_AUTH_FORBIDDEN", "no_subject_device_association")
        if ctx.device_id is not None and ctx.device_id not in since_by_device:
            raise RawExportError("UAD_AUTH_FORBIDDEN", "device_not_associated_with_subject")
        return tuple((device, since_by_device[device]) for device in sorted(since_by_device))

    def _query_rows(
        self,
        ctx: AuthorizedExportContext,
        scoped_windows: tuple[tuple[str, Any], ...],
    ) -> list[dict[str, Any]]:
        if ctx.target == TARGET_RAW_ENVELOPES:
            return self._query_raw_envelopes(ctx, scoped_windows)
        return self._query_raw_observations(ctx, scoped_windows)

    def _query_raw_envelopes(
        self,
        ctx: AuthorizedExportContext,
        scoped_windows: tuple[tuple[str, Any], ...],
    ) -> list[dict[str, Any]]:
        clauses = ["tenant_id = %s::uuid"]
        params: list[Any] = [ctx.tenant_id]
        if ctx.device_id is not None:
            clauses.append("device_id = %s::uuid")
            params.append(ctx.device_id)
        clauses.append(SCOPED_WINDOW_CLAUSE)
        params.extend([[device for device, _ in scoped_windows], [since for _, since in scoped_windows]])
        if ctx.cursor_ingested_at is not None and ctx.cursor_envelope_id is not None:
            clauses.append("(ingested_at, envelope_id) > (%s::timestamptz, %s::uuid)")
            params.extend([ctx.cursor_ingested_at, ctx.cursor_envelope_id])
        params.append(ctx.limit + 1)
        sql = f"""
            SELECT envelope_id::text, tenant_id::text, device_id::text,
                   source_id::text, source_record_id, observed_at, ingested_at,
                   collector_version, schema_version, raw_value, payload_sha256
              FROM user_data.raw_envelopes
             WHERE {' AND '.join(clauses)}
             ORDER BY ingested_at ASC, envelope_id ASC
             LIMIT %s
        """
        with self._service._role_transaction(RAW_ENVELOPE_READER_ROLE, ctx.tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, tuple(params))
                out: list[dict[str, Any]] = []
                for row in cur.fetchall():
                    raw_val = row[9]
                    if isinstance(raw_val, str):
                        raw_val = json.loads(raw_val)
                    out.append(
                        {
                            "envelope_id": str(row[0]),
                            "tenant_id": str(row[1]),
                            "device_id": str(row[2]),
                            "source_id": str(row[3]),
                            "source_record_id": str(row[4]),
                            "observed_at": _utc_iso(row[5]),
                            "ingested_at": _utc_iso(row[6]),
                            "collector_version": str(row[7]),
                            "schema_version": str(row[8]),
                            "raw_value": raw_val,
                            "payload_sha256": str(row[10]),
                        }
                    )
                return out

    def _query_raw_observations(
        self,
        ctx: AuthorizedExportContext,
        scoped_windows: tuple[tuple[str, Any], ...],
    ) -> list[dict[str, Any]]:
        clauses = ["tenant_id = %s::uuid"]
        params: list[Any] = [ctx.tenant_id]
        if ctx.device_id is not None:
            clauses.append("device_id = %s::uuid")
            params.append(ctx.device_id)
        clauses.append(SCOPED_WINDOW_CLAUSE)
        params.extend([[device for device, _ in scoped_windows], [since for _, since in scoped_windows]])
        if ctx.cursor_ingested_at is not None and ctx.cursor_envelope_id is not None:
            clauses.append("(ingested_at, envelope_id) > (%s::timestamptz, %s::uuid)")
            params.extend([ctx.cursor_ingested_at, ctx.cursor_envelope_id])
        params.append(ctx.limit + 1)
        sql = f"""
            SELECT envelope_id::text, tenant_id::text, device_id::text,
                   source_id::text, source_record_id, observed_at, ingested_at,
                   collector_version, schema_version, content_type, payload_size,
                   payload_sha256, cipher_suite, key_id, nonce, storage_backend,
                   ciphertext, object_uri, sealed_at, redacted_at, redaction_reason
              FROM user_data.raw_observations
             WHERE {' AND '.join(clauses)}
             ORDER BY ingested_at ASC, envelope_id ASC
             LIMIT %s
        """
        with self._service._role_transaction(RAW_OBSERVATION_READER_ROLE, ctx.tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, tuple(params))
                out: list[dict[str, Any]] = []
                for row in cur.fetchall():
                    nonce_val = row[14]
                    cipher_val = row[16]
                    out.append(
                        {
                            "envelope_id": str(row[0]),
                            "tenant_id": str(row[1]),
                            "device_id": str(row[2]),
                            "source_id": str(row[3]),
                            "source_record_id": str(row[4]),
                            "observed_at": _utc_iso(row[5]),
                            "ingested_at": _utc_iso(row[6]),
                            "collector_version": str(row[7]),
                            "schema_version": str(row[8]),
                            "content_type": str(row[9]),
                            "payload_size": int(row[10]),
                            "payload_sha256": str(row[11]),
                            "cipher_suite": str(row[12]),
                            "key_id": str(row[13]),
                            "nonce_b64": base64.b64encode(bytes(nonce_val)).decode("ascii")
                            if nonce_val is not None
                            else None,
                            "storage_backend": str(row[15]),
                            "ciphertext_b64": base64.b64encode(bytes(cipher_val)).decode("ascii")
                            if cipher_val is not None
                            else None,
                            "object_uri": str(row[17]) if row[17] is not None else None,
                            "sealed_at": _utc_iso(row[18]),
                            "redacted_at": _utc_iso(row[19]),
                            "redaction_reason": str(row[20]) if row[20] is not None else None,
                        }
                    )
                return out


__all__ = [
    "ALLOWED_TARGETS",
    "AsyncRawExportService",
    "AuthorizedExportContext",
    "CONTROL_OWNER",
    "DEFAULT_MAX_ROWS",
    "FORBIDDEN_SYNCHRONOUS_RAW_PARAMS",
    "HARD_ROW_CAP",
    "HOP_ID",
    "PATH_ID",
    "RAW_ENVELOPE_READER_ROLE",
    "RAW_OBSERVATION_READER_ROLE",
    "REQUIRED_SCOPE",
    "RawExportError",
    "RawExportJob",
    "RawExportMetrics",
    "RawExportReceipt",
    "RawExportRequest",
    "RawExportResult",
    "RawExportWorker",
    "SCOPE_ASSOCIATED_DEVICES",
    "TARGET_RAW_ENVELOPES",
    "TARGET_RAW_OBSERVATIONS",
    "assert_no_synchronous_raw_read",
    "scrub_text",
]
