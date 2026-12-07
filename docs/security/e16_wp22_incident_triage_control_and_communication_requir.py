"""Incident triage, control, evidence custody, and communication verifier (UAD-E16-WP22-T01 / #1224).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP22-T01 (#1224): Incident class ownership, containment, escalation,
    disclosure approval, and designated-channel enforcement for suspected exposure,
    key failure, and lost collector identity.
  - UAD-E16-WP22-T01-ST01 (#1299): Time-bound severity decision matrix, tenant-scope
    verification, SLA tracking, and lifecycle state transitions to review and closure.
  - UAD-E16-WP22-T01-ST02 (#1300): Non-sensitive evidence preservation, hash-chained
    custody receipts, pre-action authorization, and operator-gated credential renewal.
  - Normative markdown table parsers for doc-fixture parity.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any, Mapping, Sequence


SCHEMA_VERSION = "1.0.0"
EXPECTED_SOURCE_COLLECTION = "user_data"
CATALOG_COLLECTIONS = frozenset({"hardware_catalog", "software_catalog"})
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
SHA256_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

DEFAULT_FORBIDDEN_EVIDENCE_KEYS: frozenset[str] = frozenset(
    {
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
        "bearer",
        "private_key",
        "passkey",
        "cpid",
        "host_cpid",
        "credential",
        "token",
        "dek",
        "data_key",
        "key_material",
        "plaintext_key",
        "pem",
        "unit_serial",
        "serial_number",
        "raw_value",
        "raw_payload",
        "raw_body",
        "source_body",
        "raw_xml",
        "raw_json",
    }
)

SENSITIVE_IDENTIFIER_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "enrollment_id",
        "key_ref",
        "source_record_id",
        "observation_id",
        "custodian_actor_id",
        "backup_manifest_id",
        "internal_diagnostic_detail",
    }
)

RAW_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "github_token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "slack_token"),
    (re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}\b"), "stripe_live_key"),
    (re.compile(r"\brk[-_]live_[A-Za-z0-9]{10,}\b"), "stripe_restricted_key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "google_api_key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "jwt"),
    (re.compile(r"\bssh-(?:rsa|ed25519|ecdsa)\s+AAAA[0-9A-Za-z+/=]{20,}"), "ssh_key"),
)

CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|client_secret|api_key|access_token|auth_token|"
    r"refresh_token|private_key)\s*[:=]\s*['\"]?[A-Za-z0-9+/_\-.$]{8,}"
)

PRODUCTION_CREDENTIAL_ACTIONS: frozenset[str] = frozenset(
    {
        "rotate_kms_key",
        "revoke_collector_credential",
        "reissue_collector_identity",
    }
)

PRODUCTION_GATED_ACTIONS: frozenset[str] = PRODUCTION_CREDENTIAL_ACTIONS | frozenset(
    {
        "quarantine_backup_snapshot",
        "freeze_tenant_exports",
        "issue_external_disclosure",
    }
)

REQUIRED_INCIDENT_CLASSES: frozenset[str] = frozenset(
    {
        "suspected_exposure",
        "key_failure",
        "lost_collector_identity",
    }
)


class IncidentPolicyErrorCode(str, Enum):
    INVALID_POLICY_DEFINITION = "invalid_policy_definition"
    COLLECTION_BOUNDARY_VIOLATION = "collection_boundary_violation"
    COMPUTE_OPT_IN_VIOLATION = "compute_opt_in_violation"
    UNKNOWN_INCIDENT_CLASS = "unknown_incident_class"
    UNKNOWN_SEVERITY = "unknown_severity"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_TRANSITION = "invalid_transition"
    UNAUTHORIZED_ACTOR_ROLE = "unauthorized_actor_role"
    SLA_BREACHED_WITHOUT_ESCALATION = "sla_breached_without_escalation"
    TENANT_SCOPE_UNVERIFIED = "tenant_scope_unverified"
    CREDENTIAL_CONTENT_FORBIDDEN_IN_EVIDENCE = "credential_content_forbidden_in_evidence"
    MISSING_EVIDENCE_PROVENANCE = "missing_evidence_provenance"
    UNVERIFIED_FIELDS_NOT_EXPLICIT = "unverified_fields_not_explicit"
    CUSTODY_CONTINUITY_BROKEN = "custody_continuity_broken"
    CUSTODY_DIGEST_MISMATCH = "custody_digest_mismatch"
    PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED = "pre_action_evidence_custody_required"
    OPERATOR_AUTHORITY_REQUIRED = "operator_authority_required"
    SENSITIVE_INFO_CHANNEL_VIOLATION = "sensitive_info_channel_violation"
    DISCLOSURE_APPROVAL_REQUIRED = "disclosure_approval_required"
    INCOMPLETE_INCIDENT_CLOSURE = "incomplete_incident_closure"


class IncidentPolicyError(Exception):
    """Fail-closed incident triage, custody, or communication policy violation."""

    def __init__(self, code: IncidentPolicyErrorCode, message: str) -> None:
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.message = message

    def to_sanitized_dict(self) -> dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.message,
            "details": {},
        }


def parse_utc_timestamp(value: Any, field: str) -> datetime:
    """Parse an ISO-8601 timezone-aware UTC timestamp; fail closed otherwise."""
    if not isinstance(value, str) or not value.strip():
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.INVALID_TIMESTAMP,
            f"missing or empty UTC timestamp for {field}",
        )
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.INVALID_TIMESTAMP,
            f"malformed timestamp for {field}",
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.INVALID_TIMESTAMP,
            f"timestamp for {field} must be timezone-aware UTC",
        )
    return parsed


def compute_receipt_sha256(receipt: Mapping[str, Any]) -> str:
    """Compute canonical sha256:<hex> digest of a custody receipt dict."""
    canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _split_csv(cell: str) -> list[str]:
    return [part.strip().strip("`") for part in cell.split(",") if part.strip()]


def _parse_bool(cell: str) -> bool:
    cleaned = cell.strip().strip("`").lower()
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    raise ValueError(f"Expected boolean cell, got {cell!r}")


def _extract_marked_table(markdown: str, marker: str) -> list[list[str]]:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    if begin not in markdown or end not in markdown:
        raise ValueError(f"Missing marker block {marker!r} in markdown document")
    block = markdown.split(begin, 1)[1].split(end, 1)[0]
    rows: list[list[str]] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if all(set(cell) <= {"-", ":"} and cell for cell in cells):
            continue
        rows.append(cells)
    if len(rows) < 2:
        raise ValueError(f"Marker block {marker!r} has no data rows")
    return rows[1:]


def parse_incident_classes_table(markdown: str) -> list[dict[str, Any]]:
    rows = _extract_marked_table(markdown, "incident-classes")
    parsed: list[dict[str, Any]] = []
    for cells in rows:
        if len(cells) != 8:
            raise ValueError(f"Expected 8 columns in incident-classes row, got {len(cells)}")
        parsed.append(
            {
                "incident_class": cells[0].strip("`"),
                "default_severity": cells[1].strip("`"),
                "first_responder_role": cells[2].strip("`"),
                "containment_decisions": _split_csv(cells[3]),
                "escalation_path": [
                    step.strip().strip("`")
                    for step in cells[4].strip("`").split("->")
                    if step.strip()
                ],
                "disclosure_approval_role": cells[5].strip("`"),
                "designated_channels": _split_csv(cells[6]),
                "collection_boundary": cells[7].strip("`"),
            }
        )
    return parsed


def parse_severity_matrix_table(markdown: str) -> list[dict[str, Any]]:
    rows = _extract_marked_table(markdown, "severity-matrix")
    parsed: list[dict[str, Any]] = []
    for cells in rows:
        if len(cells) != 11:
            raise ValueError(f"Expected 11 columns in severity-matrix row, got {len(cells)}")
        parsed.append(
            {
                "severity": cells[0].strip("`"),
                "severity_owner_role": cells[1].strip("`"),
                "first_responder_role": cells[2].strip("`"),
                "tenant_scope_verifier_role": cells[3].strip("`"),
                "escalation_target_role": cells[4].strip("`"),
                "recovery_approval_role": cells[5].strip("`"),
                "closure_approval_role": cells[6].strip("`"),
                "acknowledge_sla_minutes": int(cells[7].strip("`")),
                "triage_and_tenant_scope_sla_minutes": int(cells[8].strip("`")),
                "escalation_sla_minutes": int(cells[9].strip("`")),
                "next_review_cadence_minutes": int(cells[10].strip("`")),
            }
        )
    return parsed


def parse_state_transitions_table(markdown: str) -> list[dict[str, Any]]:
    rows = _extract_marked_table(markdown, "state-transitions")
    parsed: list[dict[str, Any]] = []
    for cells in rows:
        if len(cells) != 7:
            raise ValueError(f"Expected 7 columns in state-transitions row, got {len(cells)}")
        parsed.append(
            {
                "from_state": cells[0].strip("`"),
                "event": cells[1].strip("`"),
                "to_state": cells[2].strip("`"),
                "required_role": cells[3].strip("`"),
                "requires_tenant_scope_verified": _parse_bool(cells[4]),
                "requires_custody_receipts": _parse_bool(cells[5]),
                "requires_operator_authority": _parse_bool(cells[6]),
            }
        )
    return parsed


def parse_communication_channels_table(markdown: str) -> list[dict[str, Any]]:
    rows = _extract_marked_table(markdown, "communication-channels")
    parsed: list[dict[str, Any]] = []
    for cells in rows:
        if len(cells) != 5:
            raise ValueError(f"Expected 5 columns in communication-channels row, got {len(cells)}")
        parsed.append(
            {
                "channel_id": cells[0].strip("`"),
                "confidentiality_tier": cells[1].strip("`"),
                "allows_sensitive_identifiers": _parse_bool(cells[2]),
                "requires_disclosure_approval": _parse_bool(cells[3]),
                "allowed_sender_roles": _split_csv(cells[4]),
            }
        )
    return parsed


def scan_for_credential_contents(
    payload: Any,
    *,
    forbidden_keys: frozenset[str] = DEFAULT_FORBIDDEN_EVIDENCE_KEYS,
    _path: str = "$",
) -> list[str]:
    """Return paths/descriptions for any forbidden credential keys or secret patterns."""
    findings: list[str] = []
    if isinstance(payload, Mapping):
        for raw_key, value in payload.items():
            key_str = str(raw_key)
            lowered = key_str.lower()
            child_path = f"{_path}.{key_str}"
            if lowered in forbidden_keys:
                findings.append(f"{child_path}: forbidden credential/raw key '{lowered}'")
            findings.extend(
                scan_for_credential_contents(
                    value, forbidden_keys=forbidden_keys, _path=child_path
                )
            )
    elif isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            findings.extend(
                scan_for_credential_contents(
                    item, forbidden_keys=forbidden_keys, _path=f"{_path}[{idx}]"
                )
            )
    elif isinstance(payload, str):
        for pattern, label in RAW_SECRET_PATTERNS:
            if pattern.search(payload):
                findings.append(f"{_path}: inline {label} pattern detected")
        if CREDENTIAL_ASSIGNMENT_RE.search(payload):
            findings.append(f"{_path}: inline credential assignment pattern detected")
    return findings


def scan_for_sensitive_identifiers(
    payload: Any,
    *,
    restricted_identifiers: Sequence[str] = (),
    allow_tenant_id: bool = False,
    _path: str = "$",
) -> list[str]:
    """Detect non-public identifiers inside a public or redacted message payload."""
    findings: list[str] = []
    forbidden_id_keys = set(SENSITIVE_IDENTIFIER_KEYS)
    if not allow_tenant_id:
        forbidden_id_keys.add("tenant_id")

    if isinstance(payload, Mapping):
        for raw_key, value in payload.items():
            key_str = str(raw_key)
            lowered = key_str.lower()
            child_path = f"{_path}.{key_str}"
            if lowered in forbidden_id_keys and value not in (None, "", []):
                findings.append(f"{child_path}: sensitive identifier key '{lowered}' disallowed")
            findings.extend(
                scan_for_sensitive_identifiers(
                    value,
                    restricted_identifiers=restricted_identifiers,
                    allow_tenant_id=allow_tenant_id,
                    _path=child_path,
                )
            )
    elif isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            findings.extend(
                scan_for_sensitive_identifiers(
                    item,
                    restricted_identifiers=restricted_identifiers,
                    allow_tenant_id=allow_tenant_id,
                    _path=f"{_path}[{idx}]",
                )
            )
    elif isinstance(payload, str):
        for identifier in restricted_identifiers:
            if identifier and identifier in payload:
                findings.append(f"{_path}: restricted identifier leaked in message text")
    return findings


def validate_incident_classes(
    incident_classes: Sequence[Mapping[str, Any]],
    channels: Mapping[str, Mapping[str, Any]],
) -> dict[str, Mapping[str, Any]]:
    """Validate that every required incident class defines responder, containment, escalation, and channels."""
    by_class: dict[str, Mapping[str, Any]] = {}
    for row in incident_classes:
        cls_name = str(row.get("incident_class", "")).strip()
        if not cls_name:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                "incident class entry missing incident_class",
            )
        if not row.get("first_responder_role"):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                f"{cls_name}: missing first_responder_role",
            )
        if not row.get("containment_decisions"):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                f"{cls_name}: missing containment_decisions",
            )
        if not row.get("escalation_path"):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                f"{cls_name}: missing escalation_path",
            )
        if not row.get("disclosure_approval_role"):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                f"{cls_name}: missing disclosure_approval_role",
            )
        designated = list(row.get("designated_channels") or ())
        if not designated:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                f"{cls_name}: missing designated_channels",
            )
        for ch_id in designated:
            ch = channels.get(ch_id)
            if ch is None or ch.get("confidentiality_tier") == "public_redacted":
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION,
                    f"{cls_name}: designated channel '{ch_id}' cannot be public or unknown",
                )
        boundary = str(row.get("collection_boundary", ""))
        if not boundary.startswith("user_data"):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.COLLECTION_BOUNDARY_VIOLATION,
                f"{cls_name}: incident class boundary must remain inside user_data",
            )
        by_class[cls_name] = row

    missing = REQUIRED_INCIDENT_CLASSES - set(by_class)
    if missing:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
            f"missing required incident classes: {sorted(missing)}",
        )
    return by_class


def validate_severity_matrix(
    severity_matrix: Sequence[Mapping[str, Any]],
) -> dict[str, Mapping[str, Any]]:
    """Validate owner roles and positive time-bound SLAs for every severity."""
    by_sev: dict[str, Mapping[str, Any]] = {}
    required_roles = (
        "severity_owner_role",
        "first_responder_role",
        "tenant_scope_verifier_role",
        "escalation_target_role",
        "recovery_approval_role",
        "closure_approval_role",
    )
    sla_fields = (
        "acknowledge_sla_minutes",
        "triage_and_tenant_scope_sla_minutes",
        "escalation_sla_minutes",
        "next_review_cadence_minutes",
    )
    for row in severity_matrix:
        sev = str(row.get("severity", "")).strip()
        if not sev:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                "severity matrix row missing severity",
            )
        for field in required_roles:
            if not str(row.get(field, "")).strip():
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                    f"{sev}: missing {field}",
                )
        for field in sla_fields:
            val = row.get(field)
            if not isinstance(val, int) or val <= 0:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                    f"{sev}: {field} must be a positive integer",
                )
        by_sev[sev] = row
    return by_sev


def validate_evidence_and_custody(
    evidence_items: Sequence[Mapping[str, Any]],
    *,
    forbidden_keys: frozenset[str] = DEFAULT_FORBIDDEN_EVIDENCE_KEYS,
) -> dict[str, tuple[Mapping[str, Any], datetime]]:
    """Verify evidence non-secret provenance, UTC timestamps, explicit unknowns, and custody chains."""
    if not evidence_items:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.MISSING_EVIDENCE_PROVENANCE,
            "at least one preserved evidence item is required",
        )

    custody_index: dict[str, tuple[Mapping[str, Any], datetime]] = {}
    for item in evidence_items:
        evidence_id = str(item.get("evidence_id", "")).strip()
        if not evidence_id:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.MISSING_EVIDENCE_PROVENANCE,
                "evidence item missing evidence_id",
            )

        secret_hits = scan_for_credential_contents(item, forbidden_keys=forbidden_keys)
        if secret_hits:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.CREDENTIAL_CONTENT_FORBIDDEN_IN_EVIDENCE,
                f"{evidence_id}: forbidden credential/raw payload content ({secret_hits[0]})",
            )

        collection = str(item.get("collection", "")).strip()
        if collection != EXPECTED_SOURCE_COLLECTION:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.COLLECTION_BOUNDARY_VIOLATION,
                f"{evidence_id}: evidence collection must be '{EXPECTED_SOURCE_COLLECTION}', got '{collection}'",
            )

        tenant_id = str(item.get("tenant_id", "")).strip()
        if not UUID_RE.fullmatch(tenant_id):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.MISSING_EVIDENCE_PROVENANCE,
                f"{evidence_id}: tenant_id must be a valid UUID",
            )

        device_id = item.get("device_id")
        if device_id is not None and not UUID_RE.fullmatch(str(device_id)):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.MISSING_EVIDENCE_PROVENANCE,
                f"{evidence_id}: device_id must be a valid UUID when present",
            )

        artifact_sha256 = str(item.get("artifact_sha256", "")).strip()
        if not SHA256_REF_RE.fullmatch(artifact_sha256):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.MISSING_EVIDENCE_PROVENANCE,
                f"{evidence_id}: artifact_sha256 must match sha256:<64-hex>",
            )

        lineage_fields = (
            "source_id",
            "source_record_id",
            "observation_id",
            "backup_manifest_id",
            "enrollment_id",
            "key_ref",
        )
        if not any(str(item.get(f, "")).strip() for f in lineage_fields):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.MISSING_EVIDENCE_PROVENANCE,
                f"{evidence_id}: must carry at least one non-sensitive source/key/enrollment lineage reference",
            )

        if "unverified_fields" not in item or not isinstance(item["unverified_fields"], list):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.UNVERIFIED_FIELDS_NOT_EXPLICIT,
                f"{evidence_id}: unverified_fields list must be explicit",
            )
        if item["unverified_fields"] and item.get("verification_status") == "verified":
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.UNVERIFIED_FIELDS_NOT_EXPLICIT,
                f"{evidence_id}: verification_status cannot be 'verified' while unverified_fields is non-empty",
            )

        observed_at = parse_utc_timestamp(item.get("observed_at"), f"{evidence_id}.observed_at")
        collected_at = parse_utc_timestamp(item.get("collected_at"), f"{evidence_id}.collected_at")
        preserved_at = parse_utc_timestamp(item.get("preserved_at"), f"{evidence_id}.preserved_at")
        if not (observed_at <= collected_at <= preserved_at):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_TIMESTAMP,
                f"{evidence_id}: timestamps must satisfy observed_at <= collected_at <= preserved_at",
            )

        receipts = item.get("custody_receipts")
        if not isinstance(receipts, list) or not receipts:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN,
                f"{evidence_id}: at least one custody receipt is required",
            )

        prev_receipt: Mapping[str, Any] | None = None
        prev_time: datetime | None = None
        for idx, receipt in enumerate(receipts, start=1):
            receipt_id = str(receipt.get("receipt_id", "")).strip()
            if not receipt_id or receipt_id in custody_index:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN,
                    f"{evidence_id}: missing or duplicate receipt_id '{receipt_id}'",
                )
            if receipt.get("evidence_id") != evidence_id:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN,
                    f"{receipt_id}: receipt evidence_id mismatch",
                )
            if receipt.get("sequence") != idx:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN,
                    f"{receipt_id}: expected sequence {idx}, got {receipt.get('sequence')}",
                )
            if receipt.get("artifact_sha256") != artifact_sha256:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.CUSTODY_DIGEST_MISMATCH,
                    f"{receipt_id}: artifact_sha256 does not match evidence digest",
                )
            if receipt.get("storage_channel") != "encrypted_evidence_vault":
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION,
                    f"{receipt_id}: custody receipts must be stored in encrypted_evidence_vault",
                )
            ts = parse_utc_timestamp(receipt.get("timestamp"), f"{receipt_id}.timestamp")
            if ts < collected_at:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.INVALID_TIMESTAMP,
                    f"{receipt_id}: custody receipt timestamp precedes collected_at",
                )
            if prev_receipt is not None:
                if receipt.get("from_custodian_role") != prev_receipt.get("to_custodian_role"):
                    raise IncidentPolicyError(
                        IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN,
                        f"{receipt_id}: custodian handoff gap from '{prev_receipt.get('to_custodian_role')}' to '{receipt.get('from_custodian_role')}'",
                    )
                assert prev_time is not None
                if ts < prev_time:
                    raise IncidentPolicyError(
                        IncidentPolicyErrorCode.CUSTODY_CONTINUITY_BROKEN,
                        f"{receipt_id}: custody timestamp moved backward",
                    )
                expected_prev_hash = compute_receipt_sha256(prev_receipt)
                if receipt.get("previous_receipt_sha256") != expected_prev_hash:
                    raise IncidentPolicyError(
                        IncidentPolicyErrorCode.CUSTODY_DIGEST_MISMATCH,
                        f"{receipt_id}: previous_receipt_sha256 hash chain mismatch",
                    )
            else:
                if receipt.get("previous_receipt_sha256") != "genesis":
                    raise IncidentPolicyError(
                        IncidentPolicyErrorCode.CUSTODY_DIGEST_MISMATCH,
                        f"{receipt_id}: first receipt must set previous_receipt_sha256='genesis'",
                    )

            custody_index[receipt_id] = (receipt, ts)
            prev_receipt = receipt
            prev_time = ts

    return custody_index


def validate_production_authorizations(
    authorizations: Sequence[Mapping[str, Any]],
    custody_index: Mapping[str, tuple[Mapping[str, Any], datetime]],
    *,
    incident_id: str,
    allowed_operator_approvers: frozenset[str] = frozenset(
        {"platform_operator", "platform_kms_custodian", "platform_security_lead", "incident_commander"}
    ),
) -> None:
    """Enforce pre-action evidence custody and operator authority before production actions."""
    for auth in authorizations:
        auth_id = str(auth.get("authorization_id", "")).strip() or "unknown_auth"
        if auth.get("incident_id") != incident_id:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                f"{auth_id}: incident_id mismatch",
            )
        action = str(auth.get("action", "")).strip()
        if action not in PRODUCTION_GATED_ACTIONS:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_POLICY_DEFINITION,
                f"{auth_id}: unknown production action '{action}'",
            )
        authorized_at = parse_utc_timestamp(auth.get("authorized_at"), f"{auth_id}.authorized_at")
        executed_at = parse_utc_timestamp(auth.get("executed_at"), f"{auth_id}.executed_at")
        if authorized_at > executed_at:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED,
                f"{auth_id}: authorized_at must precede or equal executed_at",
            )

        receipt_ids = auth.get("custody_receipt_ids")
        if not isinstance(receipt_ids, list) or not receipt_ids:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED,
                f"{auth_id}: production action '{action}' requires prior custody_receipt_ids",
            )
        for rid in receipt_ids:
            entry = custody_index.get(str(rid))
            if entry is None:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED,
                    f"{auth_id}: unknown custody receipt '{rid}'",
                )
            _, receipt_ts = entry
            if receipt_ts > executed_at:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED,
                    f"{auth_id}: custody receipt '{rid}' timestamp is after executed_at",
                )

        if auth.get("environment") == "production" or action in PRODUCTION_CREDENTIAL_ACTIONS:
            approver_role = str(auth.get("approved_by_role", "")).strip()
            if (
                auth.get("operator_authority_verified") is not True
                or approver_role not in allowed_operator_approvers
                or not str(auth.get("signed_opt_in_ref", "")).strip()
            ):
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED,
                    f"{auth_id}: '{action}' requires verified operator authority and signed_opt_in_ref",
                )


def _allowed_roles_for_slot(
    role_slot: str,
    severity_row: Mapping[str, Any],
    incident_class_row: Mapping[str, Any],
) -> set[str]:
    if role_slot == "first_responder_role":
        return {
            str(severity_row["first_responder_role"]),
            str(incident_class_row["first_responder_role"]),
        }
    if role_slot in severity_row:
        return {str(severity_row[role_slot])}
    return {role_slot}


def validate_timeline_and_sla(
    exercise: Mapping[str, Any],
    *,
    severity_matrix: Mapping[str, Mapping[str, Any]],
    transitions: Sequence[Mapping[str, Any]],
    incident_class_row: Mapping[str, Any],
) -> dict[str, Any]:
    """Trace an incident lifecycle timeline, verifying SLAs, roles, tenant scope, and closure."""
    initial_severity = str(exercise.get("initial_severity", "")).strip()
    if initial_severity not in severity_matrix:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.UNKNOWN_SEVERITY,
            f"unknown severity '{initial_severity}'",
        )
    active_severity = initial_severity
    severity_row = severity_matrix[active_severity]

    detected_at = parse_utc_timestamp(exercise.get("detected_at"), "detected_at")
    timeline = exercise.get("timeline")
    if not isinstance(timeline, list) or not timeline:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.INVALID_TRANSITION,
            "incident timeline must contain at least one event",
        )

    transition_map = {(t["from_state"], t["event"]): t for t in transitions}
    current_state = "DETECTED"
    prev_ts = detected_at
    ack_at: datetime | None = None
    triage_at: datetime | None = None
    escalated_at: datetime | None = None
    tenant_scope_verified = False
    has_custody_receipts = bool(exercise.get("evidence_items"))

    for step_idx, step in enumerate(timeline, start=1):
        event = str(step.get("event", "")).strip()
        actor_role = str(step.get("actor_role", "")).strip()
        ts = parse_utc_timestamp(step.get("timestamp"), f"timeline[{step_idx}].timestamp")
        if ts < prev_ts:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_TIMESTAMP,
                f"timeline[{step_idx}] timestamp precedes prior step",
            )

        spec = transition_map.get((current_state, event))
        if spec is None:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.INVALID_TRANSITION,
                f"disallowed transition from {current_state} on '{event}'",
            )

        allowed_roles = _allowed_roles_for_slot(
            str(spec["required_role"]), severity_row, incident_class_row
        )
        if actor_role not in allowed_roles:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.UNAUTHORIZED_ACTOR_ROLE,
                f"role '{actor_role}' not permitted for {current_state}->{spec['to_state']} (expected {sorted(allowed_roles)})",
            )

        if event == "verify_tenant_scope":
            if step.get("tenant_scope_verified") is not True or step.get("catalog_schemas_unaffected") is not True:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.TENANT_SCOPE_UNVERIFIED,
                    "verify_tenant_scope requires tenant_scope_verified=true and catalog_schemas_unaffected=true",
                )
            tenant_scope_verified = True

        if spec["requires_tenant_scope_verified"] and not tenant_scope_verified:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.TENANT_SCOPE_UNVERIFIED,
                f"transition to {spec['to_state']} blocked before tenant-scope verification",
            )
        if spec["requires_custody_receipts"] and not has_custody_receipts:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.PRE_ACTION_EVIDENCE_CUSTODY_REQUIRED,
                f"transition to {spec['to_state']} blocked without custody receipts",
            )
        if spec["requires_operator_authority"] and step.get("operator_authority_verified") is not True:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.OPERATOR_AUTHORITY_REQUIRED,
                f"transition to {spec['to_state']} requires operator_authority_verified=true",
            )

        if event == "acknowledge" and ack_at is None:
            ack_at = ts
            ack_elapsed = (ack_at - detected_at).total_seconds() / 60.0
            if ack_elapsed > float(severity_row["acknowledge_sla_minutes"]) and not step.get("sla_breach_escalated"):
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.SLA_BREACHED_WITHOUT_ESCALATION,
                    f"acknowledgement elapsed {ack_elapsed:.1f}m exceeds SLA {severity_row['acknowledge_sla_minutes']}m",
                )

        if event == "verify_tenant_scope" and triage_at is None:
            triage_at = ts
            triage_elapsed = (triage_at - detected_at).total_seconds() / 60.0
            if triage_elapsed > float(severity_row["triage_and_tenant_scope_sla_minutes"]) and not step.get("sla_breach_escalated"):
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.SLA_BREACHED_WITHOUT_ESCALATION,
                    f"triage elapsed {triage_elapsed:.1f}m exceeds SLA {severity_row['triage_and_tenant_scope_sla_minutes']}m",
                )

        if event == "escalate_sla_or_impact":
            escalated_at = ts
            upgraded = step.get("upgraded_severity")
            if upgraded:
                if upgraded not in severity_matrix:
                    raise IncidentPolicyError(
                        IncidentPolicyErrorCode.UNKNOWN_SEVERITY,
                        f"unknown upgraded_severity '{upgraded}'",
                    )
                active_severity = str(upgraded)
                severity_row = severity_matrix[active_severity]

        current_state = str(spec["to_state"])
        prev_ts = ts

    if ack_at is None or triage_at is None:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.SLA_BREACHED_WITHOUT_ESCALATION,
            "timeline must record both acknowledge and verify_tenant_scope timestamps",
        )

    if current_state != "CLOSED":
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.INCOMPLETE_INCIDENT_CLOSURE,
            f"paper exercise must reach CLOSED state, ended in {current_state}",
        )

    return {
        "final_state": current_state,
        "active_severity": active_severity,
        "ack_elapsed_minutes": round((ack_at - detected_at).total_seconds() / 60.0, 2),
        "triage_elapsed_minutes": round((triage_at - detected_at).total_seconds() / 60.0, 2),
        "escalated": escalated_at is not None,
    }


def validate_communications(
    messages: Sequence[Mapping[str, Any]],
    *,
    channels: Mapping[str, Mapping[str, Any]],
    incident_class_row: Mapping[str, Any],
    restricted_identifiers: Sequence[str] = (),
    forbidden_keys: frozenset[str] = DEFAULT_FORBIDDEN_EVIDENCE_KEYS,
) -> None:
    """Ensure no credentials appear on any channel and sensitive identifiers stay in designated channels."""
    designated = set(incident_class_row.get("designated_channels") or ())
    disclosure_approver = str(incident_class_row["disclosure_approval_role"])

    for msg in messages:
        msg_id = str(msg.get("message_id", "")).strip() or "unknown_message"
        channel_id = str(msg.get("channel_id", "")).strip()
        channel = channels.get(channel_id)
        if channel is None:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION,
                f"{msg_id}: unknown communication channel '{channel_id}'",
            )

        sender_role = str(msg.get("sender_role", "")).strip()
        if sender_role not in set(channel.get("allowed_sender_roles") or ()):
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.UNAUTHORIZED_ACTOR_ROLE,
                f"{msg_id}: sender role '{sender_role}' disallowed on channel '{channel_id}'",
            )

        parse_utc_timestamp(msg.get("sent_at"), f"{msg_id}.sent_at")

        secret_hits = scan_for_credential_contents(msg, forbidden_keys=forbidden_keys)
        if secret_hits:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.CREDENTIAL_CONTENT_FORBIDDEN_IN_EVIDENCE,
                f"{msg_id}: communication leaks credential content ({secret_hits[0]})",
            )

        if channel.get("requires_disclosure_approval"):
            if msg.get("disclosure_approved") is not True or msg.get("approved_by_role") != disclosure_approver:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.DISCLOSURE_APPROVAL_REQUIRED,
                    f"{msg_id}: disclosure on '{channel_id}' requires approval by '{disclosure_approver}'",
                )

        if not channel.get("allows_sensitive_identifiers"):
            allow_tenant_id = channel.get("confidentiality_tier") == "tenant_scoped_redacted"
            leak_hits = scan_for_sensitive_identifiers(
                msg,
                restricted_identifiers=restricted_identifiers,
                allow_tenant_id=allow_tenant_id,
            )
            if leak_hits:
                raise IncidentPolicyError(
                    IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION,
                    f"{msg_id}: sensitive identifier disallowed on '{channel_id}' ({leak_hits[0]})",
                )
        elif channel_id not in designated:
            raise IncidentPolicyError(
                IncidentPolicyErrorCode.SENSITIVE_INFO_CHANNEL_VIOLATION,
                f"{msg_id}: restricted channel '{channel_id}' is not designated for this incident class",
            )


def evaluate_incident_dossier(
    dossier: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Run complete end-to-end validation of an incident dossier/exercise against the policy."""
    channels = {c["channel_id"]: c for c in policy["communication_channels"]}
    incident_classes = validate_incident_classes(policy["incident_classes"], channels)
    severity_matrix = validate_severity_matrix(policy["severity_matrix"])
    transitions = policy["state_transitions"]

    incident_id = str(dossier.get("incident_id", "")).strip()
    incident_class_name = str(dossier.get("incident_class", "")).strip()
    if incident_class_name not in incident_classes:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.UNKNOWN_INCIDENT_CLASS,
            f"{incident_id}: unknown incident_class '{incident_class_name}'",
        )
    incident_class_row = incident_classes[incident_class_name]

    if dossier.get("source_collection") != EXPECTED_SOURCE_COLLECTION:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.COLLECTION_BOUNDARY_VIOLATION,
            f"{incident_id}: source_collection must be '{EXPECTED_SOURCE_COLLECTION}'",
        )
    if dossier.get("catalog_schemas_mutated") is not False:
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.COLLECTION_BOUNDARY_VIOLATION,
            f"{incident_id}: hardware_catalog and software_catalog must remain unmutated",
        )
    if dossier.get("compute_participation_state_after_containment") != "paused_or_disabled":
        raise IncidentPolicyError(
            IncidentPolicyErrorCode.COMPUTE_OPT_IN_VIOLATION,
            f"{incident_id}: containment must pause/disable compute participation without enabling workloads",
        )

    custody_index = validate_evidence_and_custody(dossier.get("evidence_items") or ())
    validate_production_authorizations(
        dossier.get("production_authorizations") or (),
        custody_index,
        incident_id=incident_id,
    )
    timeline_summary = validate_timeline_and_sla(
        dossier,
        severity_matrix=severity_matrix,
        transitions=transitions,
        incident_class_row=incident_class_row,
    )

    restricted_identifiers: list[str] = []
    for item in dossier.get("evidence_items") or ():
        for key in (
            "device_id",
            "enrollment_id",
            "key_ref",
            "source_record_id",
            "observation_id",
            "backup_manifest_id",
        ):
            val = item.get(key)
            if isinstance(val, str) and val:
                restricted_identifiers.append(val)

    validate_communications(
        dossier.get("communications") or (),
        channels=channels,
        incident_class_row=incident_class_row,
        restricted_identifiers=restricted_identifiers,
    )

    return {
        "incident_id": incident_id,
        "incident_class": incident_class_name,
        "evidence_count": len(dossier.get("evidence_items") or ()),
        "custody_receipt_count": len(custody_index),
        "authorization_count": len(dossier.get("production_authorizations") or ()),
        "communication_count": len(dossier.get("communications") or ()),
        **timeline_summary,
    }
