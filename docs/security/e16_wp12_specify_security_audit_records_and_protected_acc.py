"""Security audit contract, redaction, deduplication, and access control (#1214).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP12-T01 (#1214): Documented security-sensitive event types across
    authentication, consent, exports, deletion, and admin changes; payload
    redaction rejecting credentials and raw source bodies; deterministic
    chronological ordering, event_id deduplication, and denial visibility.
  - UAD-E16-WP12-T01-ST01 (#1237): Event schema v1.0.0, retention class
    ``audit_logs``, required timezone-aware UTC ``observed_at`` /
    ``ingested_at``, explicit ``timely`` vs ``delayed`` ingestion status, and
    retry/fail-closed semantics.
  - UAD-E16-WP12-T01-ST02 (#1238): Strict reader/writer separation with fake
    service roles, immutable append-only in-memory sink (no edit/delete),
    tenant-scoped reads/exports omitting operator-only fields, and sink failure
    expectations.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

INLINE_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "jwt_token",
    ),
    (re.compile(r"ssh-(?:rsa|ed25519|ecdsa)\s+AAAA[0-9A-Za-z+/=]{20,}"), "ssh_key"),
)

REQUIRED_EVENT_FIELDS: tuple[str, ...] = (
    "event_id",
    "schema_version",
    "retention_class",
    "event_type",
    "operation_domain",
    "actor_category",
    "actor_id",
    "action",
    "tenant_scope",
    "outcome",
    "observed_at",
    "ingested_at",
    "ingestion_status",
    "correlation_id",
    "source_collection",
    "metadata",
)


class AuditErrorCode(str, Enum):
    INVALID_SCHEMA = "invalid_audit_schema"
    UNSUPPORTED_VERSION = "unsupported_schema_version"
    INVALID_RETENTION_CLASS = "invalid_retention_class"
    COLLECTION_BOUNDARY_VIOLATION = "collection_boundary_violation"
    UNKNOWN_EVENT_TYPE = "unknown_event_type"
    INVALID_ACTOR_CATEGORY = "invalid_actor_category"
    INVALID_OUTCOME = "invalid_outcome"
    MISSING_TIMESTAMP = "missing_timestamp"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_TIMESTAMP_ORDER = "invalid_timestamp_order"
    INGESTION_STATUS_MISMATCH = "ingestion_status_mismatch"
    FORBIDDEN_PAYLOAD_FIELD = "forbidden_payload_field"
    CONFLICTING_EVENT_ID = "conflicting_event_id_payload"
    UNAUTHORIZED_ROLE = "unauthorized_audit_role"
    TENANT_MISMATCH = "tenant_mismatch"
    OPERATOR_OPT_IN_REQUIRED = "operator_opt_in_required"
    AUDIT_LOGS_IMMUTABLE = "audit_logs_immutable"
    SINK_UNAVAILABLE = "audit_sink_unavailable"
    BUFFER_EXHAUSTED = "audit_sink_buffer_exhausted"


class AuditError(Exception):
    """Fail-closed audit contract or access error with sanitized output."""

    def __init__(self, code: AuditErrorCode, message: str) -> None:
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.message = message

    def to_sanitized_dict(self) -> dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.message,
            "details": {},
        }


@dataclass(frozen=True)
class AuditPrincipal:
    """Verified caller identity interacting with the audit subsystem."""

    role: str
    actor_id: str
    tenant_id: str | None = None
    opt_in_signed: bool = False


@dataclass(frozen=True)
class AppendResult:
    status: str  # "appended" | "deduplicated"
    event_id: str
    ingestion_status: str
    stored_count: int


def parse_utc_timestamp(value: Any, field_name: str) -> datetime:
    """Parse a required timezone-aware UTC ISO-8601 timestamp fail closed."""
    if value is None or not isinstance(value, str) or not value.strip():
        raise AuditError(
            AuditErrorCode.MISSING_TIMESTAMP,
            f"required timestamp '{field_name}' is missing or empty",
        )
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise AuditError(
            AuditErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' is not valid ISO-8601",
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AuditError(
            AuditErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' must include a UTC timezone offset",
        )
    if parsed.utcoffset().total_seconds() != 0:
        raise AuditError(
            AuditErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' must use UTC (+00:00 or Z)",
        )
    return parsed.astimezone(timezone.utc)


def _scan_forbidden_content(
    obj: Any,
    forbidden_keys: frozenset[str],
    operator_only_keys: frozenset[str],
    *,
    allow_operator_keys: bool,
) -> None:
    """Reject credential fields, raw source bodies, and inline key material."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            lowered = str(key).lower()
            if lowered in forbidden_keys:
                raise AuditError(
                    AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD,
                    f"forbidden credential or raw-body field '{lowered}' rejected",
                )
            if not allow_operator_keys and lowered in operator_only_keys:
                raise AuditError(
                    AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD,
                    f"operator-only field '{lowered}' cannot appear in tenant metadata",
                )
            _scan_forbidden_content(
                value,
                forbidden_keys,
                operator_only_keys,
                allow_operator_keys=allow_operator_keys,
            )
    elif isinstance(obj, list):
        for item in obj:
            _scan_forbidden_content(
                item,
                forbidden_keys,
                operator_only_keys,
                allow_operator_keys=allow_operator_keys,
            )
    elif isinstance(obj, str):
        for pattern, label in INLINE_SECRET_PATTERNS:
            if pattern.search(obj):
                raise AuditError(
                    AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD,
                    f"inline secret material ({label}) rejected in audit payload",
                )


def _strip_operator_fields(
    obj: Any, operator_only_keys: frozenset[str]
) -> Any:
    """Recursively omit operator_metadata and operator-only keys for exports/reads."""
    if isinstance(obj, dict):
        return {
            k: _strip_operator_fields(v, operator_only_keys)
            for k, v in obj.items()
            if str(k).lower() not in operator_only_keys
        }
    if isinstance(obj, list):
        return [_strip_operator_fields(item, operator_only_keys) for item in obj]
    return obj


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def validate_audit_event(
    event: dict[str, Any],
    spec: dict[str, Any],
) -> dict[str, Any]:
    """Validate an audit event against the E16-WP12 schema and return a normalized copy."""
    if not isinstance(event, dict):
        raise AuditError(AuditErrorCode.INVALID_SCHEMA, "audit event must be a JSON object")

    for req_field in REQUIRED_EVENT_FIELDS:
        if req_field not in event:
            if req_field in ("observed_at", "ingested_at"):
                raise AuditError(
                    AuditErrorCode.MISSING_TIMESTAMP,
                    f"missing required timestamp field '{req_field}'",
                )
            raise AuditError(
                AuditErrorCode.INVALID_SCHEMA,
                f"missing required audit field '{req_field}'",
            )

    event_id = event["event_id"]
    if not isinstance(event_id, str) or not UUID_RE.fullmatch(event_id):
        raise AuditError(AuditErrorCode.INVALID_SCHEMA, "event_id must be a valid UUID")

    if event["schema_version"] != spec["schema_version"]:
        raise AuditError(
            AuditErrorCode.UNSUPPORTED_VERSION,
            "unsupported audit event schema_version",
        )

    if event["retention_class"] != spec["retention_class"]:
        raise AuditError(
            AuditErrorCode.INVALID_RETENTION_CLASS,
            "audit records must declare retention_class 'audit_logs'",
        )

    if event["source_collection"] != "user_data":
        raise AuditError(
            AuditErrorCode.COLLECTION_BOUNDARY_VIOLATION,
            "audit events may reside only in user_data, never in catalogs",
        )

    catalog_by_type = {item["event_type"]: item for item in spec["event_catalog"]}
    event_type = event["event_type"]
    if event_type not in catalog_by_type:
        raise AuditError(
            AuditErrorCode.UNKNOWN_EVENT_TYPE,
            f"undocumented audit event_type '{event_type}'",
        )
    catalog_entry = catalog_by_type[event_type]

    if event["operation_domain"] != catalog_entry["operation_domain"]:
        raise AuditError(
            AuditErrorCode.INVALID_SCHEMA,
            "operation_domain does not match documented event_type",
        )
    if event["action"] != catalog_entry["action"]:
        raise AuditError(
            AuditErrorCode.INVALID_SCHEMA,
            "action does not match documented event_type",
        )

    actor_category = event["actor_category"]
    if actor_category not in spec["actor_categories"] or (
        actor_category not in catalog_entry["allowed_actor_categories"]
    ):
        raise AuditError(
            AuditErrorCode.INVALID_ACTOR_CATEGORY,
            f"actor_category '{actor_category}' not permitted for '{event_type}'",
        )

    actor_id = event["actor_id"]
    if not isinstance(actor_id, str) or not actor_id.strip():
        raise AuditError(AuditErrorCode.INVALID_SCHEMA, "actor_id must be non-empty")

    correlation_id = event["correlation_id"]
    if not isinstance(correlation_id, str) or not correlation_id.strip():
        raise AuditError(AuditErrorCode.INVALID_SCHEMA, "correlation_id must be non-empty")

    outcome = event["outcome"]
    if outcome not in spec["outcomes"] or outcome not in catalog_entry["supported_outcomes"]:
        raise AuditError(
            AuditErrorCode.INVALID_OUTCOME,
            f"outcome '{outcome}' is invalid for '{event_type}'",
        )

    tenant_scope = event["tenant_scope"]
    if not isinstance(tenant_scope, dict):
        raise AuditError(AuditErrorCode.INVALID_SCHEMA, "tenant_scope must be an object")
    scope_kind = tenant_scope.get("scope_kind")
    if scope_kind not in ("tenant", "device", "platform_operator"):
        raise AuditError(AuditErrorCode.INVALID_SCHEMA, "invalid tenant_scope.scope_kind")
    scope_tenant_id = tenant_scope.get("tenant_id")
    if scope_kind in ("tenant", "device"):
        if not isinstance(scope_tenant_id, str) or not UUID_RE.fullmatch(scope_tenant_id):
            raise AuditError(
                AuditErrorCode.INVALID_SCHEMA,
                "tenant_scope.tenant_id must be a valid UUID",
            )
    if scope_kind == "device":
        scope_device_id = tenant_scope.get("device_id")
        if not isinstance(scope_device_id, str) or not UUID_RE.fullmatch(scope_device_id):
            raise AuditError(
                AuditErrorCode.INVALID_SCHEMA,
                "device-scoped event requires a valid UUID device_id",
            )

    observed_dt = parse_utc_timestamp(event["observed_at"], "observed_at")
    ingested_dt = parse_utc_timestamp(event["ingested_at"], "ingested_at")
    if ingested_dt < observed_dt:
        raise AuditError(
            AuditErrorCode.INVALID_TIMESTAMP_ORDER,
            "ingested_at cannot precede observed_at",
        )

    lag_seconds = (ingested_dt - observed_dt).total_seconds()
    threshold = float(spec["delayed_ingestion_threshold_seconds"])
    expected_status = "delayed" if lag_seconds > threshold else "timely"
    ingestion_status = event["ingestion_status"]
    if ingestion_status not in spec["ingestion_statuses"]:
        raise AuditError(
            AuditErrorCode.INVALID_SCHEMA,
            "unknown ingestion_status",
        )
    if ingestion_status != expected_status:
        raise AuditError(
            AuditErrorCode.INGESTION_STATUS_MISMATCH,
            f"ingestion_status '{ingestion_status}' disagrees with observed/ingested lag",
        )

    metadata = event["metadata"]
    if not isinstance(metadata, dict):
        raise AuditError(AuditErrorCode.INVALID_SCHEMA, "metadata must be a JSON object")
    if outcome == "denied":
        denial_reason = metadata.get("denial_reason")
        if not isinstance(denial_reason, str) or not denial_reason.strip():
            raise AuditError(
                AuditErrorCode.INVALID_SCHEMA,
                "denied outcome requires non-empty metadata.denial_reason",
            )

    forbidden_keys = frozenset(k.lower() for k in spec["forbidden_payload_keys"])
    operator_only_keys = frozenset(k.lower() for k in spec["operator_only_fields"])
    _scan_forbidden_content(
        metadata, forbidden_keys, operator_only_keys, allow_operator_keys=False
    )

    operator_metadata = event.get("operator_metadata")
    if operator_metadata is not None:
        if not isinstance(operator_metadata, dict):
            raise AuditError(
                AuditErrorCode.INVALID_SCHEMA,
                "operator_metadata must be a JSON object when present",
            )
        _scan_forbidden_content(
            operator_metadata, forbidden_keys, operator_only_keys, allow_operator_keys=True
        )

    normalized = copy.deepcopy(event)
    normalized["observed_at"] = observed_dt.isoformat().replace("+00:00", "Z")
    normalized["ingested_at"] = ingested_dt.isoformat().replace("+00:00", "Z")
    return normalized


class InMemoryAuditSink:
    """Append-only, role-enforced, tenant-isolated in-memory audit sink."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self._spec = copy.deepcopy(spec)
        self._role_matrix = {
            entry["role"]: entry for entry in self._spec["role_permissions"]
        }
        self._operator_only_keys = frozenset(
            k.lower() for k in self._spec["operator_only_fields"]
        )
        self._events_by_id: dict[str, dict[str, Any]] = {}
        self._canonical_by_id: dict[str, str] = {}
        self.sink_unavailable: bool = False

    def _require_role_entry(self, principal: AuditPrincipal) -> dict[str, Any]:
        entry = self._role_matrix.get(principal.role)
        if entry is None:
            raise AuditError(
                AuditErrorCode.UNAUTHORIZED_ROLE,
                "unknown role denied fail closed",
            )
        return entry

    def append(self, principal: AuditPrincipal, event: dict[str, Any]) -> AppendResult:
        """Validate and append an audit event as an authorized writer service."""
        role_entry = self._require_role_entry(principal)
        if not role_entry["append"]:
            raise AuditError(
                AuditErrorCode.UNAUTHORIZED_ROLE,
                f"role '{principal.role}' is not permitted to append audit events",
            )
        if self.sink_unavailable:
            raise AuditError(
                AuditErrorCode.SINK_UNAVAILABLE,
                "audit sink unavailable; fail closed",
            )

        normalized = validate_audit_event(event, self._spec)
        event_id = normalized["event_id"]
        canonical = _canonical_json(normalized)

        if event_id in self._events_by_id:
            if self._canonical_by_id[event_id] == canonical:
                return AppendResult(
                    status="deduplicated",
                    event_id=event_id,
                    ingestion_status=normalized["ingestion_status"],
                    stored_count=len(self._events_by_id),
                )
            raise AuditError(
                AuditErrorCode.CONFLICTING_EVENT_ID,
                "conflicting payload for existing event_id rejected",
            )

        self._events_by_id[event_id] = normalized
        self._canonical_by_id[event_id] = canonical
        return AppendResult(
            status="appended",
            event_id=event_id,
            ingestion_status=normalized["ingestion_status"],
            stored_count=len(self._events_by_id),
        )

    def _authorize_read(
        self,
        principal: AuditPrincipal,
        *,
        for_export: bool,
        tenant_id: str | None,
    ) -> dict[str, Any]:
        role_entry = self._require_role_entry(principal)
        perm_key = "export" if for_export else "query_tenant"
        if not role_entry[perm_key]:
            raise AuditError(
                AuditErrorCode.UNAUTHORIZED_ROLE,
                f"role '{principal.role}' is not permitted to read or export audit logs",
            )

        if role_entry["query_all_tenants"]:
            if not principal.opt_in_signed:
                raise AuditError(
                    AuditErrorCode.OPERATOR_OPT_IN_REQUIRED,
                    "operator audit access requires signed opt-in",
                )
            return role_entry

        if not principal.tenant_id or not UUID_RE.fullmatch(principal.tenant_id):
            raise AuditError(
                AuditErrorCode.TENANT_MISMATCH,
                "tenant-scoped reader requires a valid principal tenant_id",
            )
        if tenant_id is not None and tenant_id != principal.tenant_id:
            raise AuditError(
                AuditErrorCode.TENANT_MISMATCH,
                "cross-tenant audit query or export denied",
            )
        return role_entry

    def query(
        self,
        principal: AuditPrincipal,
        *,
        tenant_id: str | None = None,
        outcome: str | None = None,
        operation_domain: str | None = None,
        ingestion_status: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query audit events in deterministic chronological order."""
        role_entry = self._authorize_read(principal, for_export=False, tenant_id=tenant_id)
        target_tenant = tenant_id if role_entry["query_all_tenants"] else principal.tenant_id

        matched: list[dict[str, Any]] = []
        for record in self._events_by_id.values():
            rec_tenant = record["tenant_scope"].get("tenant_id")
            if target_tenant is not None and rec_tenant != target_tenant:
                continue
            if outcome is not None and record["outcome"] != outcome:
                continue
            if operation_domain is not None and record["operation_domain"] != operation_domain:
                continue
            if ingestion_status is not None and record["ingestion_status"] != ingestion_status:
                continue
            projected = copy.deepcopy(record)
            if not role_entry["view_operator_fields"]:
                projected = _strip_operator_fields(projected, self._operator_only_keys)
            matched.append(projected)

        matched.sort(key=lambda item: (item["observed_at"], item["ingested_at"], item["event_id"]))
        return matched

    def export_events(
        self,
        principal: AuditPrincipal,
        *,
        tenant_id: str | None = None,
        outcome: str | None = None,
    ) -> dict[str, Any]:
        """Export ordered audit records, omitting operator-only fields for tenant readers."""
        role_entry = self._authorize_read(principal, for_export=True, tenant_id=tenant_id)
        target_tenant = tenant_id if role_entry["query_all_tenants"] else principal.tenant_id

        events = []
        for record in self._events_by_id.values():
            rec_tenant = record["tenant_scope"].get("tenant_id")
            if target_tenant is not None and rec_tenant != target_tenant:
                continue
            if outcome is not None and record["outcome"] != outcome:
                continue
            projected = copy.deepcopy(record)
            if not role_entry["view_operator_fields"]:
                projected = _strip_operator_fields(projected, self._operator_only_keys)
            events.append(projected)

        events.sort(key=lambda item: (item["observed_at"], item["ingested_at"], item["event_id"]))
        body_digest = hashlib.sha256(_canonical_json(events).encode("utf-8")).hexdigest()
        return {
            "schema_version": self._spec["schema_version"],
            "retention_class": self._spec["retention_class"],
            "exported_by_role": principal.role,
            "tenant_id": target_tenant,
            "includes_operator_fields": bool(role_entry["view_operator_fields"]),
            "count": len(events),
            "events": events,
            "export_sha256": body_digest,
        }

    def edit_event(
        self, principal: AuditPrincipal, event_id: str, patch: dict[str, Any]
    ) -> None:
        """Prohibit modifying any stored audit event regardless of role."""
        del event_id, patch
        self._require_role_entry(principal)
        raise AuditError(
            AuditErrorCode.AUDIT_LOGS_IMMUTABLE,
            "audit logs are append-only and cannot be edited",
        )

    def delete_event(self, principal: AuditPrincipal, event_id: str) -> None:
        """Prohibit deleting any stored audit event regardless of role."""
        del event_id
        self._require_role_entry(principal)
        raise AuditError(
            AuditErrorCode.AUDIT_LOGS_IMMUTABLE,
            "audit logs are immutable and cannot be deleted by principals",
        )

    @property
    def total_events(self) -> int:
        return len(self._events_by_id)


@dataclass
class _PendingAuditItem:
    event: dict[str, Any]
    attempts: int = 0


@dataclass
class AuditEmitterWithRetry:
    """Audit emitter enforcing fail-closed critical paths and bounded delayed retry."""

    sink: InMemoryAuditSink
    writer: AuditPrincipal
    spec: dict[str, Any]
    pending_buffer: list[_PendingAuditItem] = field(default_factory=list)

    def emit(self, event: dict[str, Any]) -> AppendResult | str:
        """Emit an event; fail closed on unbuffered critical mutations or buffer retries."""
        # Validate structure and redaction before buffering or writing.
        normalized = validate_audit_event(event, self.spec)
        fail_closed_ops = set(self.spec["sink_failure_modes"]["fail_closed_operations"])
        policy = self.spec["sink_failure_modes"]["bounded_retry_policy"]

        try:
            return self.sink.append(self.writer, normalized)
        except AuditError as err:
            if err.code != AuditErrorCode.SINK_UNAVAILABLE:
                raise
            if normalized["event_type"] in fail_closed_ops:
                raise AuditError(
                    AuditErrorCode.SINK_UNAVAILABLE,
                    f"fail-closed security operation '{normalized['event_type']}' aborted on sink outage",
                ) from err
            if len(self.pending_buffer) >= int(policy["max_buffer_events"]):
                raise AuditError(
                    AuditErrorCode.BUFFER_EXHAUSTED,
                    "bounded audit retry buffer full",
                ) from err
            self.pending_buffer.append(_PendingAuditItem(event=normalized, attempts=1))
            return "buffered_for_retry"

    def flush_retries(self, now_utc: str) -> list[AppendResult]:
        """Flush buffered events when the sink recovers, marking delayed ingestion."""
        now_dt = parse_utc_timestamp(now_utc, "ingested_at")
        policy = self.spec["sink_failure_modes"]["bounded_retry_policy"]
        max_retries = int(policy["max_retries"])
        threshold = float(policy["mark_delayed_after_seconds"])

        results: list[AppendResult] = []
        remaining: list[_PendingAuditItem] = []

        for item in self.pending_buffer:
            candidate = copy.deepcopy(item.event)
            observed_dt = parse_utc_timestamp(candidate["observed_at"], "observed_at")
            lag_seconds = (now_dt - observed_dt).total_seconds()
            candidate["ingested_at"] = now_dt.isoformat().replace("+00:00", "Z")
            candidate["ingestion_status"] = "delayed" if lag_seconds > threshold else "timely"
            if isinstance(candidate.get("operator_metadata"), dict):
                candidate["operator_metadata"]["sink_retry_count"] = item.attempts

            try:
                res = self.sink.append(self.writer, candidate)
                results.append(res)
            except AuditError as err:
                if err.code != AuditErrorCode.SINK_UNAVAILABLE:
                    raise
                next_attempts = item.attempts + 1
                if next_attempts > max_retries:
                    raise AuditError(
                        AuditErrorCode.BUFFER_EXHAUSTED,
                        "audit retry limit exceeded during sink outage",
                    ) from err
                remaining.append(_PendingAuditItem(event=item.event, attempts=next_attempts))

        self.pending_buffer = remaining
        return results


def _extract_marked_table(doc_text: str, marker: str, expected_cols: int) -> list[list[str]]:
    match = re.search(
        rf"<!-- BEGIN {re.escape(marker)} -->\s*(.*?)\s*<!-- END {re.escape(marker)} -->",
        doc_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError(f"missing '{marker}' markers in markdown")
    lines = [ln.strip() for ln in match.group(1).splitlines() if ln.strip().startswith("|")]
    if len(lines) < 3:
        raise ValueError(f"table '{marker}' has fewer than 3 lines")
    rows: list[list[str]] = []
    for line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        if len(cells) != expected_cols:
            raise ValueError(f"unexpected column count in '{marker}' row: {line}")
        rows.append(cells)
    return rows


def parse_event_catalog_from_doc(doc_text: str) -> list[dict[str, Any]]:
    """Parse the marker-delimited event-catalog table from docs/security/audit.md."""
    rows = _extract_marked_table(doc_text, "event-catalog", expected_cols=7)
    parsed: list[dict[str, Any]] = []
    for cells in rows:
        parsed.append(
            {
                "event_type": cells[0],
                "operation_domain": cells[1],
                "action": cells[2],
                "allowed_actor_categories": [c.strip() for c in cells[3].split(",") if c.strip()],
                "writer_role": cells[4],
                "restricted_readers": [c.strip() for c in cells[5].split(",") if c.strip()],
                "supported_outcomes": [c.strip() for c in cells[6].split(",") if c.strip()],
            }
        )
    return parsed


def parse_role_permissions_from_doc(doc_text: str) -> list[dict[str, Any]]:
    """Parse the marker-delimited role-permissions table from docs/security/audit.md."""
    rows = _extract_marked_table(doc_text, "role-permissions", expected_cols=8)
    parsed: list[dict[str, Any]] = []
    for cells in rows:
        parsed.append(
            {
                "role": cells[0],
                "append": cells[1] == "true",
                "query_tenant": cells[2] == "true",
                "query_all_tenants": cells[3] == "true",
                "export": cells[4] == "true",
                "edit_or_delete": cells[5] == "true",
                "view_operator_fields": cells[6] == "true",
                "scope": cells[7],
            }
        )
    return parsed
