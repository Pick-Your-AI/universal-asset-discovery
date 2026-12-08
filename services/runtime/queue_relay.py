"""Outbox queue relay runtime (H_UNRESOLVED_QUEUE).

Explicit ``OutboxQueueRelay`` owner bridging ``user_data.outbox``
(``PgDurableQueue``) to worker processors with:
- Strict ``kind == 'observation'`` and ID-only message enforcement (refuses
  payload-bearing outbox messages or non-``observation`` kinds fail-closed).
- Bounded exponential-backoff retry via ``PgDurableQueue.nack`` and
  ``user_data.dead_letters`` quarantine after ``max_attempts``.
- Exactly-once side-effect protection via ``user_data.processed``
  (``PgDurableQueue.apply_once``).
- Per-tenant fair leasing via ``PgDurableQueue.lease_fair``.
- Low-cardinality counters with closed label sets (zero ``tenant_id`` or
  ``device_id`` keys in exported metric labels).

Pure Python 3.12+ stdlib + lazy ``psycopg`` via ``PgDurableQueue``.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import inspect
import re
from typing import Any

from services.ingest.queue.durable.durable_queue import KIND, Lease, Rejected
from services.pg.connection import ensure_utc_datetime, validate_tenant_id, validate_uuid
from services.pg.ingest_repos import PgDurableQueue

HOP_ID = "H_UNRESOLVED_QUEUE"
CONTROL_OWNER = "Ingestion Service Owner"
ALLOWED_MESSAGE_KIND = KIND

ALLOWED_ID_ONLY_FIELDS: frozenset[str] = frozenset(
    {
        "message_id",
        "token",
        "envelope_id",
        "tenant_id",
        "device_id",
        "source_namespace",
        "kind",
        "attempts",
        "expires_at",
    }
)
FORBIDDEN_PAYLOAD_FIELDS: frozenset[str] = frozenset(
    {
        "raw_value",
        "raw_payload",
        "payload",
        "normalized_value",
        "ciphertext",
        "nonce",
        "body",
        "data",
        "serial_number",
        "unit_serial",
    }
)

_MAX_SERIES = 256
_MAX_ERROR_LEN = 256
_ALLOWED_STAGES: frozenset[str] = frozenset({"lease", "validate", "process", "ack", "nack", "requeue"})
_ALLOWED_OUTCOMES: frozenset[str] = frozenset(
    {
        "leased",
        "processed",
        "idempotent_skip",
        "retried",
        "dead_lettered",
        "rejected",
        "requeued",
    }
)
_ALLOWED_NAMESPACES: frozenset[str] = frozenset({"boinc", "fah", "foldingathome", "osquery", "fleet", "other"})
_ALLOWED_ERROR_CLASSES: frozenset[str] = frozenset(
    {
        "none",
        "non_observation_kind",
        "payload_bearing_message",
        "invalid_identity",
        "processor_error",
        "lease_lost",
        "retry_exhausted",
        "not_found",
    }
)
_LABEL_ALLOWLIST: dict[str, frozenset[str]] = {
    "stage": _ALLOWED_STAGES,
    "outcome": _ALLOWED_OUTCOMES,
    "source_namespace": _ALLOWED_NAMESPACES,
    "error_class": _ALLOWED_ERROR_CLASSES,
}
_FORBIDDEN_LABEL_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "tenant",
        "device_id",
        "device_uuid",
        "device",
        "envelope_id",
        "receipt_id",
        "message_id",
        "subject_id",
        "user_id",
        "lease_token",
        "source_id",
        "source_record_id",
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


def scrub_relay_error(message: str) -> str:
    """Scrub identifiers, digests, and credentials before persisting or logging relay errors."""
    text = str(message).replace("\r", " ").replace("\n", " ")
    for pattern, replacement in _SCRUB_PATTERNS:
        text = pattern.sub(replacement, text)
    return text[:_MAX_ERROR_LEN]


class QueueRelayError(ValueError):
    """Fail-closed validation or policy error on an outbox relay message."""

    def __init__(self, reason_code: str, error_class: str, message: str) -> None:
        self.reason_code = reason_code
        self.error_class = error_class
        super().__init__(message)


@dataclass(frozen=True)
class OutboxRelayMessage:
    """Validated ID-only ``kind='observation'`` relay message."""

    message_id: int
    token: str
    envelope_id: str
    tenant_id: str
    device_id: str
    source_namespace: str
    attempts: int
    expires_at: float
    kind: str = ALLOWED_MESSAGE_KIND

    def to_lease(self) -> Lease:
        return Lease(
            message_id=self.message_id,
            token=self.token,
            envelope_id=self.envelope_id,
            tenant_id=self.tenant_id,
            device_id=self.device_id,
            source_namespace=self.source_namespace,
            attempts=self.attempts,
            expires_at=self.expires_at,
        )


def _extract_fields(raw_msg: Any) -> dict[str, Any]:
    if isinstance(raw_msg, Mapping):
        return dict(raw_msg)
    if hasattr(raw_msg, "__dict__"):
        return dict(vars(raw_msg))
    raise QueueRelayError(
        "invalid_message_shape",
        "invalid_identity",
        "outbox message must be a Lease, object, or mapping",
    )


def validate_outbox_message(raw_msg: Any) -> OutboxRelayMessage:
    """Enforce ``kind == 'observation'`` and ID-only fields fail-closed."""
    fields = _extract_fields(raw_msg)

    for key in fields:
        lower = str(key).lower()
        if lower in FORBIDDEN_PAYLOAD_FIELDS:
            raise QueueRelayError(
                "payload_bearing_outbox_message",
                "payload_bearing_message",
                f"outbox relay refuses payload-bearing field {key!r}",
            )
        if lower not in ALLOWED_ID_ONLY_FIELDS:
            raise QueueRelayError(
                "unexpected_outbox_field",
                "payload_bearing_message",
                f"outbox relay refuses non-ID field {key!r}",
            )

    kind = fields.get("kind", ALLOWED_MESSAGE_KIND)
    if kind != ALLOWED_MESSAGE_KIND:
        raise QueueRelayError(
            "non_observation_kind",
            "non_observation_kind",
            f"outbox relay accepts kind={ALLOWED_MESSAGE_KIND!r} only, got {kind!r}",
        )

    try:
        tenant_id = validate_tenant_id(fields.get("tenant_id"))
        device_id = validate_uuid(fields.get("device_id"), field_name="device_id")
        envelope_id = validate_uuid(fields.get("envelope_id"), field_name="envelope_id")
    except Exception as exc:
        raise QueueRelayError(
            "invalid_outbox_identity",
            "invalid_identity",
            "outbox message contains invalid tenant/device/envelope UUID",
        ) from exc

    source_namespace = fields.get("source_namespace")
    if not isinstance(source_namespace, str) or not source_namespace.strip():
        raise QueueRelayError(
            "missing_source_namespace",
            "invalid_identity",
            "outbox message missing source_namespace",
        )

    token = fields.get("token")
    if not isinstance(token, str) or not token.strip():
        raise QueueRelayError(
            "missing_lease_token",
            "invalid_identity",
            "outbox message missing lease token",
        )

    message_id = fields.get("message_id")
    attempts = fields.get("attempts")
    expires_at = fields.get("expires_at")
    if isinstance(message_id, bool) or not isinstance(message_id, int):
        raise QueueRelayError("invalid_message_id", "invalid_identity", "message_id must be int")
    if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 0:
        raise QueueRelayError("invalid_attempts", "invalid_identity", "attempts must be non-negative int")
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        raise QueueRelayError("invalid_expires_at", "invalid_identity", "expires_at must be numeric")

    return OutboxRelayMessage(
        message_id=message_id,
        token=token,
        envelope_id=envelope_id,
        tenant_id=tenant_id,
        device_id=device_id,
        source_namespace=source_namespace.strip(),
        attempts=attempts,
        expires_at=float(expires_at),
        kind=ALLOWED_MESSAGE_KIND,
    )


class RelayMetrics:
    """Low-cardinality counter registry for ``OutboxQueueRelay``."""

    def __init__(self) -> None:
        self.counters: dict[tuple[str, tuple[tuple[str, str], ...]], int] = defaultdict(int)
        self.overflow = 0

    @staticmethod
    def _clean_label(key: str, value: str) -> str:
        allowed = _LABEL_ALLOWLIST[key]
        if value in allowed:
            return value
        if "other" in allowed:
            return "other"
        raise ValueError(f"Invalid relay metric label {key}={value!r}")

    def inc(
        self,
        metric_name: str,
        *,
        stage: str,
        outcome: str,
        source_namespace: str = "other",
        error_class: str = "none",
    ) -> None:
        labels = (
            ("error_class", self._clean_label("error_class", error_class)),
            ("outcome", self._clean_label("outcome", outcome)),
            ("source_namespace", self._clean_label("source_namespace", source_namespace)),
            ("stage", self._clean_label("stage", stage)),
        )
        key = (metric_name, labels)
        if key not in self.counters and len(self.counters) >= _MAX_SERIES:
            self.overflow += 1
            return
        self.counters[key] += 1

    def count(self, metric_name: str = "uad_queue_relay_events_total", **labels: str) -> int:
        return sum(
            val
            for (name, lbls), val in self.counters.items()
            if name == metric_name and all(dict(lbls).get(k) == v for k, v in labels.items())
        )

    def snapshot(self) -> dict[str, Any]:
        return {
            "counters": [
                {"name": name, "labels": dict(labels), "value": value}
                for (name, labels), value in sorted(self.counters.items())
            ],
            "totals": {
                "leased": self.count(outcome="leased"),
                "processed": self.count(outcome="processed"),
                "idempotent_skip": self.count(outcome="idempotent_skip"),
                "retried": self.count(outcome="retried"),
                "dead_lettered": self.count(outcome="dead_lettered"),
                "rejected": self.count(outcome="rejected"),
                "requeued": self.count(outcome="requeued"),
            },
            "series_count": len(self.counters),
            "series_overflow": self.overflow,
        }

    def validate(self) -> list[str]:
        violations: list[str] = []
        for item in self.snapshot()["counters"]:
            for key, val in item["labels"].items():
                if key.lower() in _FORBIDDEN_LABEL_KEYS or key not in _LABEL_ALLOWLIST:
                    violations.append(f"disallowed label key {key!r}")
                    continue
                if val not in _LABEL_ALLOWLIST[key]:
                    violations.append(f"label {key}={val!r} outside closed set")
                for pat in _IDENTIFYING_PATTERNS:
                    if pat.search(str(val)):
                        violations.append(f"identifying value in label {key!r}")
        return violations


def _invoke_processor(
    processor: Callable[..., Any],
    msg: OutboxRelayMessage,
    conn: Any,
) -> Any:
    sig = inspect.signature(processor)
    positional = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    if has_varargs or len(positional) >= 2:
        return processor(msg, conn)
    return processor(msg)


class OutboxQueueRelay:
    """Explicit H_UNRESOLVED_QUEUE owner bridging PgDurableQueue -> worker processor."""

    hop_id: str = HOP_ID
    owner: str = CONTROL_OWNER

    def __init__(
        self,
        queue: PgDurableQueue,
        processor: Callable[..., Any],
        *,
        worker_id: str = "uad-outbox-relay-worker",
        consumer_name: str = "outbox-queue-relay",
        clock: Callable[[], datetime] | None = None,
        metrics: RelayMetrics | None = None,
    ) -> None:
        if not callable(processor):
            raise TypeError("processor must be callable")
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        if not isinstance(consumer_name, str) or not consumer_name.strip():
            raise ValueError("consumer_name must be a non-empty string")
        self.queue = queue
        self.processor = processor
        self.worker_id = worker_id
        self.consumer_name = consumer_name
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.metrics = metrics or RelayMetrics()

    def _quarantine_or_nack_invalid(self, raw_lease: Any, exc: QueueRelayError) -> bool:
        """Fail closed on an invalid/non-observation/payload-bearing lease without invoking processor."""
        has_lease_fields = (
            isinstance(raw_lease, Mapping)
            and all(k in raw_lease for k in ("tenant_id", "message_id", "token"))
        ) or (
            hasattr(raw_lease, "tenant_id")
            and hasattr(raw_lease, "message_id")
            and hasattr(raw_lease, "token")
        )
        quarantine_fn = getattr(self.queue, "quarantine", None)
        if callable(quarantine_fn) and has_lease_fields:
            return bool(quarantine_fn(raw_lease, exc.reason_code))
        if has_lease_fields:
            nack_fn = getattr(self.queue, "nack", None)
            if callable(nack_fn):
                return bool(nack_fn(raw_lease, exc.reason_code))
        return False

    def process_one(self, tenant_ids: Sequence[str]) -> dict[str, Any] | None:
        """Fair-lease one outbox message across ``tenant_ids`` and dispatch safely."""
        if not tenant_ids:
            return None
        validated_tenants = [validate_tenant_id(t) for t in dict.fromkeys(tenant_ids)]
        raw_lease = self.queue.lease_fair(self.worker_id, validated_tenants)
        if raw_lease is None:
            return None

        raw_ns = str(getattr(raw_lease, "source_namespace", "other") if not isinstance(raw_lease, Mapping) else raw_lease.get("source_namespace", "other"))
        try:
            msg = validate_outbox_message(raw_lease)
        except QueueRelayError as exc:
            self._quarantine_or_nack_invalid(raw_lease, exc)
            self.metrics.inc(
                "uad_queue_relay_events_total",
                stage="validate",
                outcome="rejected",
                source_namespace=raw_ns,
                error_class=exc.error_class,
            )
            self.metrics.inc(
                "uad_queue_relay_errors_total",
                stage="validate",
                outcome="rejected",
                source_namespace=raw_ns,
                error_class=exc.error_class,
            )
            return {
                "status": "rejected",
                "reason": exc.reason_code,
                "error_class": exc.error_class,
                "processor_invoked": False,
                "timestamp_utc": ensure_utc_datetime(self.clock()).isoformat().replace("+00:00", "Z"),
            }

        self.metrics.inc(
            "uad_queue_relay_events_total",
            stage="lease",
            outcome="leased",
            source_namespace=msg.source_namespace,
        )
        lease = msg.to_lease()

        def _effect(conn: Any) -> Any:
            return _invoke_processor(self.processor, msg, conn)

        try:
            applied = self.queue.apply_once(self.consumer_name, lease, _effect)
        except Exception as exc:
            scrubbed = scrub_relay_error(str(exc) or type(exc).__name__)
            nacked = self.queue.nack(lease, scrubbed)
            max_attempts = int(getattr(self.queue, "max_attempts", 5))
            exhausted = bool(nacked and lease.attempts >= max_attempts)
            outcome = "dead_lettered" if exhausted else "retried"
            err_class = "retry_exhausted" if exhausted else "processor_error"
            self.metrics.inc(
                "uad_queue_relay_events_total",
                stage="nack",
                outcome=outcome,
                source_namespace=msg.source_namespace,
                error_class=err_class,
            )
            self.metrics.inc(
                "uad_queue_relay_errors_total",
                stage="process",
                outcome=outcome,
                source_namespace=msg.source_namespace,
                error_class=err_class,
            )
            return {
                "status": outcome,
                "nacked": nacked,
                "dead_lettered": exhausted,
                "attempts": lease.attempts,
                "tenant_id": lease.tenant_id,
                "envelope_id": lease.envelope_id,
                "message_id": lease.message_id,
                "error": scrubbed,
            }

        acked = self.queue.ack(lease)
        if not acked:
            self.metrics.inc(
                "uad_queue_relay_errors_total",
                stage="ack",
                outcome="retried",
                source_namespace=msg.source_namespace,
                error_class="lease_lost",
            )
            return {
                "status": "lease_lost",
                "applied": applied,
                "acked": False,
                "tenant_id": lease.tenant_id,
                "envelope_id": lease.envelope_id,
                "message_id": lease.message_id,
            }

        outcome = "processed" if applied else "idempotent_skip"
        self.metrics.inc(
            "uad_queue_relay_events_total",
            stage="process",
            outcome=outcome,
            source_namespace=msg.source_namespace,
        )
        return {
            "status": "acked",
            "applied": applied,
            "idempotent_skip": not applied,
            "acked": True,
            "attempts": lease.attempts,
            "tenant_id": lease.tenant_id,
            "envelope_id": lease.envelope_id,
            "message_id": lease.message_id,
        }

    def drain(self, tenant_ids: Sequence[str], *, max_messages: int = 100) -> list[dict[str, Any]]:
        """Drain up to ``max_messages`` fairly across ``tenant_ids``."""
        if isinstance(max_messages, bool) or not isinstance(max_messages, int) or max_messages <= 0:
            raise ValueError("max_messages must be a positive integer")
        outcomes: list[dict[str, Any]] = []
        for _ in range(max_messages):
            outcome = self.process_one(tenant_ids)
            if outcome is None:
                break
            outcomes.append(outcome)
        return outcomes

    def requeue_dead(self, message_id: int, *, tenant_id: str) -> None:
        """Requeue a dead-lettered observation message under strict tenant scope."""
        tid = validate_tenant_id(tenant_id)
        try:
            self.queue.requeue_dead(message_id, tenant_id=tid)
        except Rejected:
            self.metrics.inc(
                "uad_queue_relay_errors_total",
                stage="requeue",
                outcome="rejected",
                error_class="non_observation_kind",
            )
            raise
        except KeyError:
            self.metrics.inc(
                "uad_queue_relay_errors_total",
                stage="requeue",
                outcome="rejected",
                error_class="not_found",
            )
            raise
        self.metrics.inc(
            "uad_queue_relay_events_total",
            stage="requeue",
            outcome="requeued",
        )


__all__ = [
    "ALLOWED_ID_ONLY_FIELDS",
    "ALLOWED_MESSAGE_KIND",
    "CONTROL_OWNER",
    "FORBIDDEN_PAYLOAD_FIELDS",
    "HOP_ID",
    "OutboxQueueRelay",
    "OutboxRelayMessage",
    "QueueRelayError",
    "RelayMetrics",
    "scrub_relay_error",
    "validate_outbox_message",
]
