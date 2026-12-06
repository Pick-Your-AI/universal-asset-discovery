"""Deterministic error handling for the read-only BOINC adapter (E04-WP15-T01 / #376).

Classifies RpcClientError dispositions from the #368 GUI RPC client into a
fixed taxonomy with fail-closed retry policy: transient failures (client
absent, timeout) retry with bounded exponential backoff, permanent failures
(auth rejected, unsupported opcode, parse failure, policy violations) never
retry. Error envelopes preserve source provenance while redacting raw XML
payloads and credentials. Retries re-issue only the same allowlisted read —
never a mutating RPC, and never an action on daemon state.

Standard library only (Python 3.12+). Flat imports from the sibling
boinc-rpc-api-integration directory.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

_SIBLING_DIR = Path(__file__).resolve().parents[1] / "boinc-rpc-api-integration"
if str(_SIBLING_DIR) not in sys.path:
    sys.path.insert(0, str(_SIBLING_DIR))

from boinc_rpc_client import (  # noqa: E402
    ALLOWED_RPC_OPS,
    MUTATING_RPCS,
    RpcClientError,
)

REDACTION_SENTINEL = "[REDACTED]"

#: Taxonomy: disposition -> (category, retryable). Permanent failures are
#: never retried; transient failures retry under the bounded policy below.
TAXONOMY: dict[str, tuple[str, bool]] = {
    "daemon_offline": ("client_absent", True),
    "timeout": ("transport_timeout", True),
    "permission_denied": ("auth_rejected", False),
    "forbidden_runtime_action": ("unsupported_opcode", False),
    "unsupported_transport": ("policy_violation", False),
    "malformed_frame": ("parse_failure", False),
    "reply_too_large": ("parse_failure", False),
    "unsupported_version": ("unsupported_version", False),
}

DEFAULT_RETRY_POLICY = {
    "base_delay_seconds": 1.0,
    "max_attempts": 3,
    "max_delay_seconds": 30.0,
}

#: No action on daemon state: these never appear in a retry plan.
FORBIDDEN_DAEMON_ACTIONS = frozenset({"launch", "install", "configure", "quit"})


@dataclass(frozen=True)
class ErrorClassification:
    """Deterministic classification of one RPC failure."""

    disposition: str
    category: str
    retryable: bool
    max_attempts: int
    base_delay_seconds: float
    max_delay_seconds: float
    audit_reason: str


def classify_error(
    error: RpcClientError,
    policy: dict | None = None,
) -> ErrorClassification:
    """Map an RpcClientError to its taxonomy entry; unknown fails closed."""
    policy = dict(DEFAULT_RETRY_POLICY if policy is None else policy)
    category, retryable = TAXONOMY.get(
        error.disposition, ("unknown", False)
    )
    return ErrorClassification(
        disposition=error.disposition,
        category=category,
        retryable=retryable,
        max_attempts=policy["max_attempts"] if retryable else 1,
        base_delay_seconds=policy["base_delay_seconds"] if retryable else 0.0,
        max_delay_seconds=policy["max_delay_seconds"] if retryable else 0.0,
        audit_reason=error.audit_reason,
    )


def compute_backoff(
    attempt: int,
    base_delay_seconds: float = DEFAULT_RETRY_POLICY["base_delay_seconds"],
    max_delay_seconds: float = DEFAULT_RETRY_POLICY["max_delay_seconds"],
) -> float:
    """Bounded exponential backoff for attempt >= 1; capped at max delay."""
    if attempt < 1:
        raise ValueError("attempt must be >= 1")
    return min(base_delay_seconds * (2 ** (attempt - 1)), max_delay_seconds)


def retry_allowed(
    classification: ErrorClassification,
    attempt: int,
    op_name: str,
) -> bool:
    """May we retry op_name at 0-based attempt? Mutating ops never retry."""
    if op_name in MUTATING_RPCS or op_name not in ALLOWED_RPC_OPS:
        return False
    if op_name in FORBIDDEN_DAEMON_ACTIONS:
        return False
    return classification.retryable and attempt < classification.max_attempts


@dataclass(frozen=True)
class ErrorEnvelope:
    """Provenance-preserving, payload-redacted error record."""

    source_id: str
    source_record_id: str
    collector_version: str
    observed_at: str
    disposition: str
    category: str
    quality_state: str
    payload: str | None
    audit_reason: str


def build_error_envelope(
    *,
    source_id: str,
    source_record_id: str,
    collector_version: str,
    observed_at: str,
    error: RpcClientError,
    raw_payload: str | None = None,
) -> ErrorEnvelope:
    """Preserve provenance while redacting raw XML and credentials.

    The raw payload is never carried forward: it is replaced by the
    redaction sentinel, so no XML fragment, credential, or secret crosses
    the telemetry boundary.
    """
    classification = classify_error(error)
    quality_state = "partial" if classification.retryable else "error"
    return ErrorEnvelope(
        source_id=source_id,
        source_record_id=source_record_id,
        collector_version=collector_version,
        observed_at=observed_at,
        disposition=classification.disposition,
        category=classification.category,
        quality_state=quality_state,
        payload=REDACTION_SENTINEL if raw_payload is not None else None,
        audit_reason=classification.audit_reason,
    )


def envelope_contains_raw_material(envelope: ErrorEnvelope) -> bool:
    """True when the envelope would leak raw XML or credential markers."""
    rendered = (
        f"{envelope.payload} {envelope.audit_reason} {envelope.source_id} "
        f"{envelope.source_record_id}"
    )
    for marker in ("<boinc_gui_rpc_reply", "<host_info", "nonce", "password", "md5"):
        if marker in rendered:
            return True
    return False
