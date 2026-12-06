"""Bounded structured operations log emitter and schema validator (UAD-E17-WP13-T01, #1290, #1313).

Validates and emits bounded structured operations logs conforming to
``ops/observability/log-schema.json``:
- Records UTC timestamp, component, severity, error code, scoped correlation ID,
  optional scoped ``audit_ref``, outcome, scrubbed message, and bounded context.
- Excludes raw source payloads, device UUIDs, tenant IDs, and secrets from shared
  ops logs, including exception paths.
- Separates restricted device/source lineage into ``user_data`` and exposes only an
  opaque ``auditref://user_data/...`` token in shared ops logs.
- Keeps discovery resilient: a missing logger or disabled/failing sink cannot crash
  passive discovery and falls back cleanly to bounded safe fallback output.

Python 3.12+ standard library only; 100% offline.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCHEMA_PATH = REPO_ROOT / "ops" / "observability" / "log-schema.json"

SCHEMA_VERSION = "1.0.0"
MAX_MESSAGE_LENGTH = 256
MAX_LOG_ENTRY_BYTES = 2048
MAX_FALLBACK_BUFFER = 128

TIMESTAMP_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$"
)
CORRELATION_ID_RE = re.compile(r"^corr:[a-z][a-z0-9_-]{1,23}:[0-9a-f]{16,32}$")
AUDIT_REF_RE = re.compile(
    r"^auditref://user_data/[a-z][a-z0-9_-]{1,31}/[0-9a-f]{16,32}$"
)
SINGLE_LINE_MESSAGE_RE = re.compile(r"^[^\r\n\x00-\x1f\x7f]{1,256}$")

FORBIDDEN_FIELD_KEYS = frozenset(
    {
        "raw_value",
        "raw_payload",
        "raw_body",
        "source_body",
        "raw_xml",
        "raw_json",
        "payload",
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "subject_id",
        "observation_id",
        "source_id",
        "source_record_id",
        "receipt_id",
        "unit_serial",
        "serial_number",
        "hostname",
        "mac_address",
        "ip_address",
        "email",
        "username",
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "authorization",
        "bearer",
        "passkey",
        "cpid",
        "command_line",
        "window_title",
    }
)

# Scrubbing patterns applied in order before any message leaves a component.
SCRUB_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "<redacted_key_block>"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "<redacted_key_block>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<redacted_key>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "<redacted_token>"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "<redacted_token>"),
    (re.compile(r"\b(?:sk|rk)[-_]live_[A-Za-z0-9]{10,}\b"), "<redacted_key>"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "<redacted_key>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "<redacted_jwt>"),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|"
            r"access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|"
            r"authorization|bearer|token)\b\s*[:=]\s*\S+"
        ),
        r"\1=<redacted>",
    ),
    (
        re.compile(
            r"(?i)\b(device_id|device_uuid|tenant_id|user_id|subject_id|unit_serial|"
            r"serial_number|raw_value|raw_payload)\b\s*[:=]\s*\S+"
        ),
        r"\1=<redacted>",
    ),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<email>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (re.compile(r"\b(?:sha256:)?[0-9a-fA-F]{32,}\b"), "<digest>"),
)

# Forbidden value patterns scanned on emitted shared ops log output.
FORBIDDEN_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "github_token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "slack_token"),
    (re.compile(r"\b(?:sk|rk)[-_]live_[A-Za-z0-9]{10,}\b"), "stripe_key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "google_api_key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "jwt_token"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "raw_uuid"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "email_address"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "ipv4_address"),
    (re.compile(r"(?<![A-Za-z0-9_:])[0-9a-fA-F]{33,}\b"), "unbounded_hex_digest"),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|"
            r"access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|"
            r"authorization|bearer|token)\s*[:=]\s*(?!<redacted>)\S+"
        ),
        "unredacted_credential_assignment",
    ),
)

ALLOWED_COMPONENTS = frozenset(
    {
        "collector",
        "ingest",
        "queue",
        "normalizer",
        "matcher",
        "api",
        "dashboard",
        "consent_gate",
        "schema_registry",
        "audit_sink",
        "database",
        "ops_logger",
    }
)
ALLOWED_SEVERITIES = frozenset({"DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"})
ALLOWED_ERROR_CODES = frozenset(
    {
        "NONE",
        "MALFORMED_EVENT",
        "DENIED_SOURCE",
        "CONSENT_REQUIRED",
        "COMPUTE_OPT_IN_REQUIRED",
        "SCHEMA_VALIDATION_FAILED",
        "UNVERIFIED_FIELD_CONFLICT",
        "SINK_UNAVAILABLE",
        "REDACTED_EXCEPTION",
        "TENANT_SCOPE_VIOLATION",
        "SIZE_BOUND_EXCEEDED",
        "UNKNOWN_ERROR",
    }
)
ALLOWED_OUTCOMES = frozenset(
    {"success", "denied", "rejected", "degraded", "fallback", "error"}
)
ALLOWED_STAGES = frozenset(
    {
        "receive",
        "validate_seal",
        "persist_raw",
        "queue_publish",
        "normalize",
        "match",
        "project",
        "dead_letter",
        "startup",
        "health_check",
        "discovery",
    }
)
ALLOWED_NAMESPACES = frozenset(
    {"boinc", "fah", "osquery", "fleet", "synthetic", "none", "other"}
)
ALLOWED_ENVIRONMENTS = frozenset(
    {"local_lab_synthetic", "dev", "staging", "production"}
)
ALLOWED_COLLECTION_BOUNDARIES = frozenset(
    {
        "ops_shared",
        "user_data_ref_only",
        "hardware_catalog_read",
        "software_catalog_read",
    }
)
ALLOWED_SINK_STATUSES = frozenset(
    {"active", "disabled", "unavailable", "fallback_safe"}
)
ALLOWED_CONTEXT_KEYS = frozenset(
    {
        "stage",
        "source_namespace",
        "environment",
        "collection_boundary",
        "passive_discovery_only",
        "compute_opt_in_granted",
        "unverified_fields_preserved",
        "sink_status",
        "redaction_applied",
        "truncated",
        "byte_size",
    }
)
REQUIRED_TOP_KEYS = (
    "schema_version",
    "timestamp_utc",
    "component",
    "severity",
    "error_code",
    "correlation_id",
    "audit_ref",
    "outcome",
    "message",
    "bounded_context",
)
REQUIRED_CONTEXT_KEYS = (
    "stage",
    "source_namespace",
    "environment",
    "collection_boundary",
    "passive_discovery_only",
    "sink_status",
    "byte_size",
)


class SinkUnavailableError(RuntimeError):
    """Raised internally by a simulated failing sink to exercise safe fallback."""


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    issues: tuple[str, ...] = ()
    byte_size: int = 0


@dataclass(frozen=True)
class EmitResult:
    emitted: bool
    fallback_recorded: bool
    sink_status: str
    entry: dict[str, Any]


def load_schema(schema_path: Path = DEFAULT_SCHEMA_PATH) -> dict[str, Any]:
    return json.loads(schema_path.read_text(encoding="utf-8"))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _iter_forbidden_keys(obj: Any, prefix: str = "") -> Iterable[str]:
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            key_str = str(key)
            path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in FORBIDDEN_FIELD_KEYS:
                yield path
            yield from _iter_forbidden_keys(value, path)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _iter_forbidden_keys(item, f"{prefix}[{idx}]")


def scan_output_for_forbidden_markers(
    output: str | Mapping[str, Any] | Sequence[Any],
    *,
    extra_forbidden_markers: Sequence[str] = (),
) -> list[str]:
    """Scan serialized or structured log output for forbidden keys, PII, secrets, or markers."""
    violations: list[str] = []

    if isinstance(output, str):
        serialized = output
        for lineno, raw_line in enumerate(output.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            for key_path in _iter_forbidden_keys(parsed):
                violations.append(f"line {lineno}: forbidden key '{key_path}'")
    elif isinstance(output, Mapping):
        for key_path in _iter_forbidden_keys(output):
            violations.append(f"forbidden key '{key_path}'")
        serialized = json.dumps(output, separators=(",", ":"), sort_keys=True)
    else:
        items = list(output)
        for idx, item in enumerate(items):
            if isinstance(item, Mapping):
                for key_path in _iter_forbidden_keys(item):
                    violations.append(f"item[{idx}]: forbidden key '{key_path}'")
        serialized = "\n".join(
            item if isinstance(item, str) else json.dumps(item, separators=(",", ":"), sort_keys=True)
            for item in items
        )

    for rx, label in FORBIDDEN_VALUE_PATTERNS:
        if rx.search(serialized):
            violations.append(f"forbidden pattern detected: {label}")

    lower_serialized = serialized.lower()
    for marker in extra_forbidden_markers:
        if not marker:
            continue
        if marker in serialized or marker.lower() in lower_serialized:
            violations.append(f"synthetic forbidden marker leaked: {marker}")

    return violations


def scrub_message(
    text: str,
    *,
    extra_forbidden_markers: Sequence[str] = (),
    max_length: int = MAX_MESSAGE_LENGTH,
) -> tuple[str, bool, bool]:
    """Scrub secrets, UUIDs, IPs, emails, control chars, and forbidden markers from text."""
    raw = str(text)
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", raw).strip()
    redacted = cleaned != raw

    for marker in extra_forbidden_markers:
        if not marker:
            continue
        if marker in cleaned:
            cleaned = cleaned.replace(marker, "<redacted_marker>")
            redacted = True
        else:
            pattern = re.compile(re.escape(marker), re.IGNORECASE)
            if pattern.search(cleaned):
                cleaned = pattern.sub("<redacted_marker>", cleaned)
                redacted = True

    for rx, replacement in SCRUB_PATTERNS:
        updated = rx.sub(replacement, cleaned)
        if updated != cleaned:
            cleaned = updated
            redacted = True

    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    if not cleaned:
        cleaned = "redacted operational event"
        redacted = True

    truncated = False
    if len(cleaned) > max_length:
        cleaned = cleaned[: max(1, max_length - 3)].rstrip() + "..."
        truncated = True

    return cleaned, redacted, truncated


def derive_scoped_correlation_id(
    scope: str,
    raw_identifier: str,
    *,
    hmac_key: bytes,
) -> str:
    """Derive a scoped correlation ID without exposing raw UUIDs or tenant IDs."""
    normalized_scope = re.sub(r"[^a-z0-9_-]", "_", scope.lower()).strip("_") or "ops"
    normalized_scope = normalized_scope[:24]
    if not normalized_scope[0].isalpha():
        normalized_scope = f"s_{normalized_scope}"[:24]
    digest = hmac.new(
        hmac_key,
        f"{normalized_scope}:{raw_identifier}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    return f"corr:{normalized_scope}:{digest}"


def validate_log_entry(
    entry: Mapping[str, Any],
    *,
    schema: Mapping[str, Any] | None = None,
    extra_forbidden_markers: Sequence[str] = (),
) -> ValidationResult:
    """Validate one operations log entry against ops/observability/log-schema.json and hygiene rules."""
    if not isinstance(entry, Mapping):
        return ValidationResult(valid=False, issues=("log entry must be a JSON object",))

    loaded_schema = schema if schema is not None else load_schema()
    issues: list[str] = []

    allowed_top = set(loaded_schema.get("properties", {}).keys()) or set(REQUIRED_TOP_KEYS)
    extra_top = sorted(set(entry.keys()) - allowed_top)
    if extra_top:
        issues.append(f"unexpected top-level fields: {', '.join(extra_top)}")

    missing_top = [key for key in REQUIRED_TOP_KEYS if key not in entry]
    if missing_top:
        issues.append(f"missing required fields: {', '.join(missing_top)}")

    if entry.get("schema_version") != SCHEMA_VERSION:
        issues.append(f"schema_version must equal {SCHEMA_VERSION!r}")

    ts = entry.get("timestamp_utc")
    if not isinstance(ts, str) or not TIMESTAMP_UTC_RE.fullmatch(ts):
        issues.append("timestamp_utc must be a strict UTC ISO-8601 string ending in Z")
    else:
        try:
            datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            issues.append("timestamp_utc is not a valid calendar timestamp")

    component = entry.get("component")
    if not isinstance(component, str) or component not in ALLOWED_COMPONENTS:
        issues.append(f"invalid component: {component!r}")

    severity = entry.get("severity")
    if not isinstance(severity, str) or severity not in ALLOWED_SEVERITIES:
        issues.append(f"invalid severity: {severity!r}")

    error_code = entry.get("error_code")
    if not isinstance(error_code, str) or error_code not in ALLOWED_ERROR_CODES:
        issues.append(f"invalid error_code: {error_code!r}")

    corr_id = entry.get("correlation_id")
    if not isinstance(corr_id, str) or not CORRELATION_ID_RE.fullmatch(corr_id):
        issues.append("correlation_id must match scoped corr:<scope>:<hex> pattern")

    audit_ref = entry.get("audit_ref")
    if audit_ref is not None and (
        not isinstance(audit_ref, str) or not AUDIT_REF_RE.fullmatch(audit_ref)
    ):
        issues.append("audit_ref must be null or match auditref://user_data/<class>/<hex>")

    outcome = entry.get("outcome")
    if not isinstance(outcome, str) or outcome not in ALLOWED_OUTCOMES:
        issues.append(f"invalid outcome: {outcome!r}")

    message = entry.get("message")
    if not isinstance(message, str) or not SINGLE_LINE_MESSAGE_RE.fullmatch(message):
        issues.append("message must be a non-empty single-line string <= 256 chars")

    # Conditional rules from log-schema.json allOf
    if severity in {"ERROR", "CRITICAL"} and error_code == "NONE":
        issues.append("severity ERROR/CRITICAL requires non-NONE error_code")
    if outcome in {"denied", "rejected", "error"} and error_code == "NONE":
        issues.append(f"outcome {outcome!r} requires non-NONE error_code")

    ctx = entry.get("bounded_context")
    if not isinstance(ctx, Mapping):
        issues.append("bounded_context must be an object")
    else:
        extra_ctx = sorted(set(ctx.keys()) - ALLOWED_CONTEXT_KEYS)
        if extra_ctx:
            issues.append(f"unexpected bounded_context keys: {', '.join(extra_ctx)}")
        missing_ctx = [k for k in REQUIRED_CONTEXT_KEYS if k not in ctx]
        if missing_ctx:
            issues.append(f"missing bounded_context keys: {', '.join(missing_ctx)}")

        if ctx.get("stage") not in ALLOWED_STAGES:
            issues.append(f"invalid bounded_context.stage: {ctx.get('stage')!r}")
        if ctx.get("source_namespace") not in ALLOWED_NAMESPACES:
            issues.append(
                f"invalid bounded_context.source_namespace: {ctx.get('source_namespace')!r}"
            )
        if ctx.get("environment") not in ALLOWED_ENVIRONMENTS:
            issues.append(f"invalid bounded_context.environment: {ctx.get('environment')!r}")
        if ctx.get("collection_boundary") not in ALLOWED_COLLECTION_BOUNDARIES:
            issues.append(
                f"invalid bounded_context.collection_boundary: {ctx.get('collection_boundary')!r}"
            )
        if ctx.get("passive_discovery_only") is not True:
            issues.append("bounded_context.passive_discovery_only must be true")
        if ctx.get("sink_status") not in ALLOWED_SINK_STATUSES:
            issues.append(f"invalid bounded_context.sink_status: {ctx.get('sink_status')!r}")

        for bool_key in (
            "compute_opt_in_granted",
            "unverified_fields_preserved",
            "redaction_applied",
            "truncated",
        ):
            if bool_key in ctx and not isinstance(ctx[bool_key], bool):
                issues.append(f"bounded_context.{bool_key} must be boolean")

        byte_size = ctx.get("byte_size")
        if not _is_strict_int(byte_size) or not (1 <= byte_size <= MAX_LOG_ENTRY_BYTES):
            issues.append("bounded_context.byte_size must be an integer in 1..2048")

        if isinstance(audit_ref, str) and ctx.get("collection_boundary") != "user_data_ref_only":
            issues.append(
                "non-null audit_ref requires bounded_context.collection_boundary == 'user_data_ref_only'"
            )

    serialized = json.dumps(entry, separators=(",", ":"), sort_keys=True)
    actual_bytes = len(serialized.encode("utf-8"))
    if actual_bytes > MAX_LOG_ENTRY_BYTES:
        issues.append(
            f"serialized entry size {actual_bytes} exceeds MAX_LOG_ENTRY_BYTES ({MAX_LOG_ENTRY_BYTES})"
        )

    marker_violations = scan_output_for_forbidden_markers(
        entry, extra_forbidden_markers=extra_forbidden_markers
    )
    issues.extend(marker_violations)

    return ValidationResult(valid=not issues, issues=tuple(issues), byte_size=actual_bytes)


class RestrictedLineageStore:
    """In-memory synthetic representation of restricted user_data lineage storage.

    Holds unit-specific source facts, raw observation payloads, device/tenant
    identifiers, and unverified field metadata strictly inside ``user_data``,
    returning only an opaque ``audit_ref`` token for shared ops logs.
    """

    def __init__(self, *, hmac_key: bytes | None = None) -> None:
        self._key = hmac_key or secrets.token_bytes(32)
        self._records: dict[str, dict[str, Any]] = {}

    def record_lineage(
        self,
        *,
        record_class: str,
        lineage_key: str,
        facts: Mapping[str, Any],
    ) -> str:
        safe_class = re.sub(r"[^a-z0-9_-]", "_", record_class.lower()).strip("_") or "lineage"
        safe_class = safe_class[:32]
        if not safe_class[0].isalpha():
            safe_class = f"r_{safe_class}"[:32]
        token_hex = hmac.new(
            self._key,
            f"{safe_class}:{lineage_key}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        audit_ref = f"auditref://user_data/{safe_class}/{token_hex}"
        self._records[audit_ref] = {
            "schema": "user_data",
            "audit_ref": audit_ref,
            "record_class": safe_class,
            "facts": dict(facts),
        }
        return audit_ref

    def get_for_authorized_operator(self, audit_ref: str) -> dict[str, Any] | None:
        return self._records.get(audit_ref)

    @property
    def count(self) -> int:
        return len(self._records)


@dataclass
class InMemorySharedOpsSink:
    """Shared operations log sink that validates and stores bounded JSONL entries."""

    enabled: bool = True
    fail_on_write: bool = False
    max_entries: int = 1024
    entries: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=1024))

    def disable(self) -> None:
        self.enabled = False

    def enable(self) -> None:
        self.enabled = True

    def write(self, entry: dict[str, Any]) -> None:
        if not self.enabled:
            raise SinkUnavailableError("shared ops log sink is disabled")
        if self.fail_on_write:
            raise SinkUnavailableError("shared ops log sink write failed")
        if len(self.entries) >= self.max_entries:
            self.entries.popleft()
        self.entries.append(entry)

    def as_jsonl(self) -> str:
        return "\n".join(json.dumps(item, separators=(",", ":"), sort_keys=True) for item in self.entries)


class OperationsLogger:
    """Bounded structured operations logger with non-crashing fallback semantics."""

    def __init__(
        self,
        *,
        sink: InMemorySharedOpsSink | None = None,
        fallback_buffer: deque[dict[str, Any]] | None = None,
        hmac_key: bytes | None = None,
        environment: str = "local_lab_synthetic",
        extra_forbidden_markers: Sequence[str] = (),
        schema: Mapping[str, Any] | None = None,
    ) -> None:
        self.sink = sink
        self.fallback_buffer: deque[dict[str, Any]] = (
            fallback_buffer if fallback_buffer is not None else deque(maxlen=MAX_FALLBACK_BUFFER)
        )
        self._key = hmac_key or secrets.token_bytes(32)
        self.environment = environment if environment in ALLOWED_ENVIRONMENTS else "local_lab_synthetic"
        self.extra_forbidden_markers = tuple(extra_forbidden_markers)
        self._schema = schema if schema is not None else load_schema()

    def _build_entry(
        self,
        *,
        component: str,
        severity: str,
        error_code: str,
        correlation_scope: str,
        correlation_raw_id: str,
        outcome: str,
        message: str,
        stage: str,
        source_namespace: str,
        audit_ref: str | None = None,
        sink_status: str = "active",
        unverified_fields_preserved: bool | None = None,
        compute_opt_in_granted: bool | None = None,
        timestamp_utc: str | None = None,
    ) -> dict[str, Any]:
        safe_component = component if component in ALLOWED_COMPONENTS else "ops_logger"
        safe_severity = severity if severity in ALLOWED_SEVERITIES else "ERROR"
        safe_error_code = error_code if error_code in ALLOWED_ERROR_CODES else "UNKNOWN_ERROR"
        safe_outcome = outcome if outcome in ALLOWED_OUTCOMES else "error"
        if safe_severity in {"ERROR", "CRITICAL"} and safe_error_code == "NONE":
            safe_error_code = "UNKNOWN_ERROR"
        if safe_outcome in {"denied", "rejected", "error"} and safe_error_code == "NONE":
            safe_error_code = "UNKNOWN_ERROR"

        safe_stage = stage if stage in ALLOWED_STAGES else "discovery"
        safe_ns = source_namespace if source_namespace in ALLOWED_NAMESPACES else "other"
        safe_sink_status = sink_status if sink_status in ALLOWED_SINK_STATUSES else "fallback_safe"

        safe_audit_ref = (
            audit_ref
            if isinstance(audit_ref, str) and AUDIT_REF_RE.fullmatch(audit_ref)
            else None
        )
        collection_boundary = "user_data_ref_only" if safe_audit_ref is not None else "ops_shared"

        scrubbed_msg, redaction_applied, truncated = scrub_message(
            message,
            extra_forbidden_markers=self.extra_forbidden_markers,
        )

        context: dict[str, Any] = {
            "stage": safe_stage,
            "source_namespace": safe_ns,
            "environment": self.environment,
            "collection_boundary": collection_boundary,
            "passive_discovery_only": True,
            "sink_status": safe_sink_status,
            "redaction_applied": redaction_applied,
            "truncated": truncated,
            "byte_size": 1,
        }
        if unverified_fields_preserved is not None:
            context["unverified_fields_preserved"] = bool(unverified_fields_preserved)
        if compute_opt_in_granted is not None:
            context["compute_opt_in_granted"] = bool(compute_opt_in_granted)

        entry: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "timestamp_utc": timestamp_utc or utc_now_iso(),
            "component": safe_component,
            "severity": safe_severity,
            "error_code": safe_error_code,
            "correlation_id": derive_scoped_correlation_id(
                correlation_scope, correlation_raw_id, hmac_key=self._key
            ),
            "audit_ref": safe_audit_ref,
            "outcome": safe_outcome,
            "message": scrubbed_msg,
            "bounded_context": context,
        }

        # Enforce hard byte bound and record exact fixed-point serialized byte size.
        for _ in range(3):
            encoded_len = len(json.dumps(entry, separators=(",", ":"), sort_keys=True).encode("utf-8"))
            if encoded_len > MAX_LOG_ENTRY_BYTES:
                overage = encoded_len - MAX_LOG_ENTRY_BYTES
                keep = max(16, len(entry["message"]) - overage - 8)
                entry["message"] = entry["message"][:keep].rstrip() + "..."
                entry["bounded_context"]["truncated"] = True
                encoded_len = len(
                    json.dumps(entry, separators=(",", ":"), sort_keys=True).encode("utf-8")
                )
            entry["bounded_context"]["byte_size"] = encoded_len

        return entry

    def _record_fallback(
        self,
        *,
        component: str,
        stage: str,
        source_namespace: str,
        correlation_scope: str,
        correlation_raw_id: str,
        audit_ref: str | None,
        reason: str,
        sink_status: str,
        error_code: str,
    ) -> EmitResult:
        fallback_entry = self._build_entry(
            component=component,
            severity="WARN",
            error_code=error_code,
            correlation_scope=correlation_scope,
            correlation_raw_id=correlation_raw_id,
            outcome="fallback",
            message=f"shared ops sink fallback ({reason})",
            stage=stage,
            source_namespace=source_namespace,
            audit_ref=audit_ref,
            sink_status=sink_status,
        )
        validation = validate_log_entry(
            fallback_entry,
            schema=self._schema,
            extra_forbidden_markers=self.extra_forbidden_markers,
        )
        if validation.valid:
            self.fallback_buffer.append(fallback_entry)
        return EmitResult(
            emitted=False,
            fallback_recorded=validation.valid,
            sink_status=sink_status,
            entry=fallback_entry,
        )

    def emit(
        self,
        *,
        component: str,
        severity: str,
        error_code: str,
        correlation_scope: str,
        correlation_raw_id: str,
        outcome: str,
        message: str,
        stage: str,
        source_namespace: str,
        audit_ref: str | None = None,
        unverified_fields_preserved: bool | None = None,
        compute_opt_in_granted: bool | None = None,
        timestamp_utc: str | None = None,
    ) -> EmitResult:
        entry = self._build_entry(
            component=component,
            severity=severity,
            error_code=error_code,
            correlation_scope=correlation_scope,
            correlation_raw_id=correlation_raw_id,
            outcome=outcome,
            message=message,
            stage=stage,
            source_namespace=source_namespace,
            audit_ref=audit_ref,
            sink_status="active",
            unverified_fields_preserved=unverified_fields_preserved,
            compute_opt_in_granted=compute_opt_in_granted,
            timestamp_utc=timestamp_utc,
        )

        validation = validate_log_entry(
            entry,
            schema=self._schema,
            extra_forbidden_markers=self.extra_forbidden_markers,
        )
        if not validation.valid:
            safe_fallback = self._build_entry(
                component="ops_logger",
                severity="ERROR",
                error_code="SCHEMA_VALIDATION_FAILED",
                correlation_scope=correlation_scope,
                correlation_raw_id=correlation_raw_id,
                outcome="fallback",
                message="blocked non-conforming log candidate before sink write",
                stage=stage,
                source_namespace=source_namespace,
                audit_ref=audit_ref,
                sink_status="fallback_safe",
            )
            self.fallback_buffer.append(safe_fallback)
            return EmitResult(
                emitted=False,
                fallback_recorded=True,
                sink_status="fallback_safe",
                entry=safe_fallback,
            )

        if self.sink is None:
            return self._record_fallback(
                component=component,
                stage=stage,
                source_namespace=source_namespace,
                correlation_scope=correlation_scope,
                correlation_raw_id=correlation_raw_id,
                audit_ref=audit_ref,
                reason="sink_missing",
                sink_status="fallback_safe",
                error_code="SINK_UNAVAILABLE",
            )

        if not self.sink.enabled:
            return self._record_fallback(
                component=component,
                stage=stage,
                source_namespace=source_namespace,
                correlation_scope=correlation_scope,
                correlation_raw_id=correlation_raw_id,
                audit_ref=audit_ref,
                reason="sink_disabled",
                sink_status="disabled",
                error_code="SINK_UNAVAILABLE",
            )

        try:
            self.sink.write(entry)
        except Exception:
            return self._record_fallback(
                component=component,
                stage=stage,
                source_namespace=source_namespace,
                correlation_scope=correlation_scope,
                correlation_raw_id=correlation_raw_id,
                audit_ref=audit_ref,
                reason="sink_write_failed",
                sink_status="unavailable",
                error_code="SINK_UNAVAILABLE",
            )

        return EmitResult(
            emitted=True,
            fallback_recorded=False,
            sink_status="active",
            entry=entry,
        )

    def emit_exception(
        self,
        *,
        component: str,
        exc: BaseException,
        stage: str,
        source_namespace: str,
        correlation_scope: str = "exception",
        correlation_raw_id: str = "unknown",
        audit_ref: str | None = None,
        error_code: str = "REDACTED_EXCEPTION",
    ) -> EmitResult:
        """Log an exception safely without stack tracebacks, secrets, or forbidden markers."""
        exc_type = type(exc).__name__
        raw_detail = str(exc)
        return self.emit(
            component=component,
            severity="ERROR",
            error_code=error_code,
            correlation_scope=correlation_scope,
            correlation_raw_id=correlation_raw_id,
            outcome="error",
            message=f"handled {exc_type}: {raw_detail}",
            stage=stage,
            source_namespace=source_namespace,
            audit_ref=audit_ref,
        )


def _safe_emit(logger: OperationsLogger | None, **kwargs: Any) -> dict[str, Any]:
    """Emit via logger when present; missing logger returns safe non-crashing status."""
    if logger is None:
        return {
            "log_status": "logger_missing_safe_noop",
            "emitted": False,
            "fallback_recorded": False,
        }
    res = logger.emit(**kwargs)
    return {
        "log_status": "emitted" if res.emitted else f"fallback_{res.sink_status}",
        "emitted": res.emitted,
        "fallback_recorded": res.fallback_recorded,
        "sink_status": res.sink_status,
        "audit_ref": res.entry.get("audit_ref"),
        "correlation_id": res.entry.get("correlation_id"),
    }


def process_discovery_or_ingest_event(
    event: Any,
    *,
    logger: OperationsLogger | None,
    restricted_store: RestrictedLineageStore | None = None,
    denied_sources: frozenset[str] | set[str] = frozenset(),
    compute_opt_in_sources: frozenset[str] | set[str] = frozenset(),
) -> dict[str, Any]:
    """Process one synthetic discovery/ingest event with bounded ops logging and safe fallback.

    - Keeps unit-specific lineage and raw payloads inside ``user_data``
      (``restricted_store``), emitting only opaque ``audit_ref`` tokens to shared logs.
    - Never crashes discovery when ``logger`` is ``None`` or its sink is disabled/failing.
    - Enforces passive discovery separation from compute participation opt-in.
    """
    if not isinstance(event, Mapping):
        audit_ref = None
        if restricted_store is not None:
            audit_ref = restricted_store.record_lineage(
                record_class="malformed_event",
                lineage_key=repr(event)[:64],
                facts={"reason": "non_mapping_event", "raw_preview_redacted": True},
            )
        log_info = _safe_emit(
            logger,
            component="ingest",
            severity="ERROR",
            error_code="MALFORMED_EVENT",
            correlation_scope="ingest",
            correlation_raw_id="non-mapping-event",
            outcome="rejected",
            message="rejected non-mapping ingest event before user_data persistence",
            stage="validate_seal",
            source_namespace="other",
            audit_ref=audit_ref,
        )
        return {
            "status": "rejected_malformed",
            "persisted_schema": None,
            "audit_ref": audit_ref,
            **log_info,
        }

    source_id = str(event.get("source_id") or "missing-source")
    source_record_id = str(event.get("source_record_id") or "missing-record")
    source_ns_raw = str(event.get("source_namespace") or "other")
    source_ns = source_ns_raw if source_ns_raw in ALLOWED_NAMESPACES else "other"
    corr_raw = f"{source_id}:{source_record_id}"

    required_keys = (
        "source_id",
        "source_record_id",
        "device_id",
        "tenant_id",
        "observed_at",
        "raw_value",
    )
    missing = [k for k in required_keys if not event.get(k)]
    ts_raw = event.get("observed_at")
    valid_ts = isinstance(ts_raw, str) and bool(TIMESTAMP_UTC_RE.fullmatch(ts_raw))

    if missing or not valid_ts:
        audit_ref = None
        if restricted_store is not None:
            audit_ref = restricted_store.record_lineage(
                record_class="malformed_event",
                lineage_key=corr_raw,
                facts={
                    "source_id": source_id,
                    "source_record_id": source_record_id,
                    "device_id": event.get("device_id"),
                    "tenant_id": event.get("tenant_id"),
                    "raw_value": event.get("raw_value"),
                    "missing_fields": missing,
                    "valid_timestamp": valid_ts,
                },
            )
        reason_detail = (
            f"missing={','.join(missing)}" if missing else "invalid_observed_at_utc"
        )
        log_info = _safe_emit(
            logger,
            component="ingest",
            severity="ERROR",
            error_code="MALFORMED_EVENT",
            correlation_scope="ingest",
            correlation_raw_id=corr_raw,
            outcome="rejected",
            message=f"malformed observation event rejected ({reason_detail})",
            stage="validate_seal",
            source_namespace=source_ns,
            audit_ref=audit_ref,
        )
        return {
            "status": "rejected_malformed",
            "persisted_schema": None,
            "audit_ref": audit_ref,
            **log_info,
        }

    # Check denied source or missing passive consent or unauthorized compute action.
    consent_state = event.get("consent_state", "passive_granted")
    requested_action = event.get("requested_action", "passive_discovery")
    if source_id in denied_sources or consent_state in {"denied", "revoked", "missing"}:
        audit_ref = None
        if restricted_store is not None:
            audit_ref = restricted_store.record_lineage(
                record_class="denied_source",
                lineage_key=corr_raw,
                facts={
                    "source_id": source_id,
                    "source_record_id": source_record_id,
                    "device_id": event.get("device_id"),
                    "tenant_id": event.get("tenant_id"),
                    "raw_value": event.get("raw_value"),
                    "consent_state": consent_state,
                    "denial_reason": "source_denied_or_consent_missing",
                },
            )
        error_code = "DENIED_SOURCE" if source_id in denied_sources else "CONSENT_REQUIRED"
        log_info = _safe_emit(
            logger,
            component="consent_gate",
            severity="WARN",
            error_code=error_code,
            correlation_scope="consent",
            correlation_raw_id=corr_raw,
            outcome="denied",
            message="source ingestion denied by consent or source policy",
            stage="validate_seal",
            source_namespace=source_ns,
            audit_ref=audit_ref,
            compute_opt_in_granted=False,
        )
        return {
            "status": "denied",
            "persisted_schema": None,
            "audit_ref": audit_ref,
            **log_info,
        }

    if requested_action == "compute_execution" and source_id not in compute_opt_in_sources:
        audit_ref = None
        if restricted_store is not None:
            audit_ref = restricted_store.record_lineage(
                record_class="compute_opt_in_denied",
                lineage_key=corr_raw,
                facts={
                    "source_id": source_id,
                    "source_record_id": source_record_id,
                    "device_id": event.get("device_id"),
                    "tenant_id": event.get("tenant_id"),
                    "requested_action": requested_action,
                },
            )
        log_info = _safe_emit(
            logger,
            component="consent_gate",
            severity="WARN",
            error_code="COMPUTE_OPT_IN_REQUIRED",
            correlation_scope="consent",
            correlation_raw_id=corr_raw,
            outcome="denied",
            message="compute participation blocked without explicit opt-in",
            stage="discovery",
            source_namespace=source_ns,
            audit_ref=audit_ref,
            compute_opt_in_granted=False,
        )
        return {
            "status": "denied_compute_opt_in",
            "persisted_schema": None,
            "compute_execution": "blocked_opt_in_required",
            "audit_ref": audit_ref,
            **log_info,
        }

    # Valid passive discovery observation -> store unit-specific lineage strictly in user_data.
    unverified_fields = list(event.get("unverified_fields") or [])
    audit_ref = None
    if restricted_store is not None:
        audit_ref = restricted_store.record_lineage(
            record_class="passive_observation",
            lineage_key=corr_raw,
            facts={
                "source_id": source_id,
                "source_record_id": source_record_id,
                "device_id": event.get("device_id"),
                "tenant_id": event.get("tenant_id"),
                "observed_at": ts_raw,
                "raw_value": event.get("raw_value"),
                "catalog_id": event.get("catalog_id"),
                "match_confidence": event.get("match_confidence"),
                "unverified_fields": unverified_fields,
            },
        )

    log_info = _safe_emit(
        logger,
        component="collector",
        severity="INFO",
        error_code="NONE",
        correlation_scope="discovery",
        correlation_raw_id=corr_raw,
        outcome="success",
        message="passive discovery observation persisted to user_data lineage",
        stage="persist_raw",
        source_namespace=source_ns,
        audit_ref=audit_ref,
        unverified_fields_preserved=True,
        compute_opt_in_granted=False,
    )

    return {
        "status": "completed_passive_only",
        "persisted_schema": "user_data",
        "compute_execution": "blocked_opt_in_required",
        "unverified_fields_explicit": True,
        "audit_ref": audit_ref,
        **log_info,
    }
