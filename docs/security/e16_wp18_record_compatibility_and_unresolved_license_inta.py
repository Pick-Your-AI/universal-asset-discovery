"""Compatibility and unresolved license intake contract (#1220).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP18 (#1204) & UAD-E16-WP18-T01 (#1220): Distinguish declared,
    detected, and concluded license per (component_id, version, platform);
    preserve source lineage; fail closed to ``unknown`` / ``hold`` on missing,
    conflicting, obsolete, or unknown license evidence (never a permissive
    default).
  - UAD-E16-WP18-T01-ST01 (#1249): License evidence table capturing component
    identity, expression, distribution use, source, and decision owner; keep
    catalog license facts separate from permission to redistribute releases.
  - UAD-E16-WP18-T01-ST02 (#1250): Approval-state progression across
    ``evidence_pending``, ``compatibility_review``, ``authorized_exception``,
    ``rejected``, and ``cleared``; unknown, missing-issuer, unauthorized-role,
    or expired approvals never clear the release gate.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import re
from typing import Any

PERMISSIVE_SPDX_IDS: frozenset[str] = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"}
)
COPYLEFT_SPDX_IDS: frozenset[str] = frozenset(
    {"GPL-2.0-only", "GPL-3.0-only", "LGPL-2.1-only", "LGPL-3.0-only"}
)
SPECIAL_UNASSERTED_VALUES: frozenset[str] = frozenset({"NONE", "NOASSERTION", "UNKNOWN"})
FORBIDDEN_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "client_secret",
        "api_key",
        "password",
        "serial_number",
        "private_key",
        "secret",
        "token",
    }
)
REQUIRED_LINEAGE_FIELDS: tuple[str, ...] = (
    "source_id",
    "source_record_id",
    "source_url",
    "source_revision",
    "retrieved_at",
)
REQUIRED_INTAKE_FIELDS: tuple[str, ...] = (
    "evidence_id",
    "schema_version",
    "source_collection",
    "component_id",
    "component_name",
    "version",
    "platform",
    "distribution_use",
    "declared_license",
    "detected_license",
    "source_lineage",
    "decision_owner",
)


class LicenseErrorCode(str, Enum):
    INVALID_SCHEMA = "invalid_license_schema"
    UNSUPPORTED_VERSION = "unsupported_schema_version"
    COLLECTION_BOUNDARY_VIOLATION = "collection_boundary_violation"
    FORBIDDEN_PAYLOAD_FIELD = "forbidden_payload_field"
    DUPLICATE_EVIDENCE = "duplicate_evidence"
    UNKNOWN_EVIDENCE = "unknown_evidence"
    INVALID_DISTRIBUTION_USE = "invalid_distribution_use"
    MISSING_TIMESTAMP = "missing_timestamp"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_TIMESTAMP_ORDER = "invalid_timestamp_order"
    AUTO_CLEARANCE_FORBIDDEN = "auto_clearance_forbidden"
    INVALID_TRANSITION = "invalid_approval_transition"
    MISSING_ISSUER = "missing_or_unauthorized_issuer"
    UNAUTHORIZED_ROLE = "unauthorized_approver_role"
    EXPIRED_APPROVAL = "expired_approval"
    UNRESOLVED_LICENSE = "unresolved_concluded_license"
    MISSING_LICENSE_TEXT = "missing_license_text"
    MISSING_RATIONALE = "missing_rationale"


class LicenseIntakeError(Exception):
    """Fail-closed licensing intake or release-gate error with sanitized details."""

    def __init__(self, code: LicenseErrorCode, message: str) -> None:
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
class ReleaseGateVerdict:
    cleared: bool
    gate_status: str  # "hold" | "blocked" | "cleared"
    reason_code: str
    approval_state: str
    concluded_status: str
    catalog_fact_preserved: bool


def parse_utc_timestamp(value: Any, field_name: str) -> datetime:
    """Parse a required timezone-aware UTC ISO-8601 timestamp fail closed."""
    if value is None or not isinstance(value, str) or not value.strip():
        raise LicenseIntakeError(
            LicenseErrorCode.MISSING_TIMESTAMP,
            f"required timestamp '{field_name}' is missing or empty",
        )
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise LicenseIntakeError(
            LicenseErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' is not valid ISO-8601",
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise LicenseIntakeError(
            LicenseErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' must include a UTC timezone offset",
        )
    if parsed.utcoffset().total_seconds() != 0:
        raise LicenseIntakeError(
            LicenseErrorCode.INVALID_TIMESTAMP,
            f"timestamp '{field_name}' must use UTC (+00:00 or Z)",
        )
    return parsed.astimezone(timezone.utc)


def find_forbidden_keys(
    payload: Any,
    forbidden_substrings: tuple[str, ...] = ("tenant", "device", "install", "serial", "user"),
) -> list[str]:
    """Find user_data/unit-specific or secret keys anywhere in a catalog payload."""
    found: set[str] = set()
    if isinstance(payload, dict):
        for key, value in payload.items():
            if isinstance(key, str):
                lowered = key.lower().replace("-", "_")
                if lowered in FORBIDDEN_SECRET_KEYS or any(
                    sub in lowered for sub in forbidden_substrings
                ):
                    found.add(key)
            found.update(find_forbidden_keys(value, forbidden_substrings))
    elif isinstance(payload, list):
        for item in payload:
            found.update(find_forbidden_keys(item, forbidden_substrings))
    return sorted(found)


def classify_license_evidence(
    declared_license: dict[str, Any],
    detected_license: dict[str, Any],
    source_lineage: dict[str, Any],
    spec: dict[str, Any],
) -> tuple[str, list[str]]:
    """Classify declared/detected evidence fail closed without permissive defaults."""
    known_ids = set(spec["known_spdx_ids"])
    obsolete_ids = set(spec["obsolete_spdx_ids"])

    declared_expr = declared_license.get("expression")
    detected_exprs = [
        str(item).strip()
        for item in (detected_license.get("expressions") or [])
        if item is not None and str(item).strip()
    ]
    detected_status = str(detected_license.get("status") or "")
    text_present = bool(detected_license.get("license_text_present", False))
    text_ref = source_lineage.get("license_text_ref")
    has_text_ref = isinstance(text_ref, str) and bool(text_ref.strip())

    unverified_fields: list[str] = ["concluded_license"]

    if not text_present or not has_text_ref or detected_status == "missing_text":
        unverified_fields.extend(["detected_license.license_text", "source_lineage.license_text_ref"])
        return "missing_license_text", sorted(set(unverified_fields))

    if detected_status == "dual_conflict" or len(detected_exprs) > 1:
        unverified_fields.append("detected_license.expressions")
        return "conflicting_dual_expression", sorted(set(unverified_fields))

    if (
        isinstance(declared_expr, str)
        and declared_expr.strip()
        and declared_expr.strip().upper() not in SPECIAL_UNASSERTED_VALUES
        and len(detected_exprs) == 1
        and declared_expr.strip() != detected_exprs[0]
    ):
        unverified_fields.extend(["declared_license.expression", "detected_license.expressions"])
        return "conflicting_dual_expression", sorted(set(unverified_fields))

    if detected_status == "marketing_label_only":
        unverified_fields.append("detected_license.expressions")
        return "marketing_label_only", sorted(set(unverified_fields))

    all_exprs = list(detected_exprs)
    if isinstance(declared_expr, str) and declared_expr.strip():
        all_exprs.append(declared_expr.strip())

    if detected_status == "obsolete" or any(expr in obsolete_ids for expr in all_exprs):
        unverified_fields.append("detected_license.expressions")
        return "obsolete_expression", sorted(set(unverified_fields))

    if (
        detected_status == "unknown"
        or not detected_exprs
        or any(expr.upper() in SPECIAL_UNASSERTED_VALUES or expr not in known_ids for expr in detected_exprs)
        or (
            isinstance(declared_expr, str)
            and declared_expr.strip().upper() in SPECIAL_UNASSERTED_VALUES
        )
        or not isinstance(declared_expr, str)
        or not declared_expr.strip()
        or declared_expr.strip() not in known_ids
    ):
        unverified_fields.append("detected_license.expressions")
        return "unknown_expression", sorted(set(unverified_fields))

    primary = detected_exprs[0]
    if primary in COPYLEFT_SPDX_IDS:
        return "copyleft_compatible", sorted(set(unverified_fields))
    if primary in PERMISSIVE_SPDX_IDS:
        return "permissive_verified", sorted(set(unverified_fields))
    return "unknown_expression", sorted(set(unverified_fields))


class InMemoryLicenseIntakeStore:
    """In-memory software_catalog license evidence & approval-gate store."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = spec
        self._records: dict[str, dict[str, Any]] = {}
        self._component_keys: set[tuple[str, str, str]] = set()
        self._transition_map: dict[tuple[str, str], dict[str, Any]] = {
            (row["from_state"], row["to_state"]): row
            for row in spec["approval_transitions"]
        }
        self._rules_by_condition: dict[str, dict[str, Any]] = {
            row["evidence_condition"]: row for row in spec["compatibility_rules"]
        }

    def get(self, evidence_id: str) -> dict[str, Any]:
        if evidence_id not in self._records:
            raise LicenseIntakeError(
                LicenseErrorCode.UNKNOWN_EVIDENCE,
                f"unknown license evidence_id '{evidence_id}'",
            )
        return copy.deepcopy(self._records[evidence_id])

    def ingest(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and record component/version/platform license evidence."""
        if not isinstance(payload, dict):
            raise LicenseIntakeError(
                LicenseErrorCode.INVALID_SCHEMA,
                "intake payload must be a JSON object",
            )
        for field in REQUIRED_INTAKE_FIELDS:
            if field not in payload:
                raise LicenseIntakeError(
                    LicenseErrorCode.INVALID_SCHEMA,
                    f"missing required intake field '{field}'",
                )

        if payload["schema_version"] != self.spec["schema_version"]:
            raise LicenseIntakeError(
                LicenseErrorCode.UNSUPPORTED_VERSION,
                "unsupported license intake schema_version",
            )

        if payload["source_collection"] != self.spec["source_collection"]:
            raise LicenseIntakeError(
                LicenseErrorCode.COLLECTION_BOUNDARY_VIOLATION,
                "license catalog evidence may reside only in software_catalog",
            )

        forbidden_subs = tuple(self.spec.get("forbidden_catalog_key_substrings", ()))
        forbidden = find_forbidden_keys(payload, forbidden_subs)
        if forbidden:
            raise LicenseIntakeError(
                LicenseErrorCode.FORBIDDEN_PAYLOAD_FIELD,
                f"forbidden user/device/secret key(s) in catalog payload: {', '.join(forbidden)}",
            )

        if payload.get("approval_state") == "cleared" or payload.get("release_gate_status") == "cleared":
            raise LicenseIntakeError(
                LicenseErrorCode.AUTO_CLEARANCE_FORBIDDEN,
                "catalog intake cannot start in a cleared approval or release-gate state",
            )

        evidence_id = str(payload["evidence_id"] or "").strip()
        component_id = str(payload["component_id"] or "").strip()
        component_name = str(payload["component_name"] or "").strip()
        version = str(payload["version"] or "").strip()
        platform = str(payload["platform"] or "").strip()
        decision_owner = str(payload["decision_owner"] or "").strip()
        if not all((evidence_id, component_id, component_name, version, platform, decision_owner)):
            raise LicenseIntakeError(
                LicenseErrorCode.INVALID_SCHEMA,
                "component identity, version, platform, and decision_owner must be non-empty",
            )

        distribution_use = str(payload["distribution_use"] or "")
        if distribution_use not in self.spec["distribution_uses"]:
            raise LicenseIntakeError(
                LicenseErrorCode.INVALID_DISTRIBUTION_USE,
                f"unsupported distribution_use '{distribution_use}'",
            )

        comp_key = (component_id, version, platform)
        if evidence_id in self._records or comp_key in self._component_keys:
            raise LicenseIntakeError(
                LicenseErrorCode.DUPLICATE_EVIDENCE,
                f"duplicate evidence_id or (component_id, version, platform) key {comp_key}",
            )

        declared_license = payload["declared_license"]
        detected_license = payload["detected_license"]
        source_lineage = payload["source_lineage"]
        if (
            not isinstance(declared_license, dict)
            or not isinstance(detected_license, dict)
            or not isinstance(source_lineage, dict)
        ):
            raise LicenseIntakeError(
                LicenseErrorCode.INVALID_SCHEMA,
                "declared_license, detected_license, and source_lineage must be JSON objects",
            )

        for lineage_field in REQUIRED_LINEAGE_FIELDS:
            val = source_lineage.get(lineage_field)
            if not isinstance(val, str) or not val.strip():
                if lineage_field == "retrieved_at":
                    raise LicenseIntakeError(
                        LicenseErrorCode.MISSING_TIMESTAMP,
                        "source_lineage.retrieved_at is required",
                    )
                raise LicenseIntakeError(
                    LicenseErrorCode.INVALID_SCHEMA,
                    f"missing required source_lineage field '{lineage_field}'",
                )
        retrieved_dt = parse_utc_timestamp(source_lineage["retrieved_at"], "retrieved_at")

        condition, unverified_fields = classify_license_evidence(
            declared_license,
            detected_license,
            source_lineage,
            self.spec,
        )
        rule = self._rules_by_condition[condition]

        compute_opt_in_required = bool(
            payload.get("compute_opt_in_required", distribution_use == "compute_worker_optional")
        )
        if distribution_use == "compute_worker_optional" and not compute_opt_in_required:
            raise LicenseIntakeError(
                LicenseErrorCode.INVALID_SCHEMA,
                "compute_worker_optional components must enforce compute_opt_in_required=true",
            )

        stored = {
            "evidence_id": evidence_id,
            "schema_version": self.spec["schema_version"],
            "source_collection": "software_catalog",
            "component_id": component_id,
            "component_name": component_name,
            "version": version,
            "platform": platform,
            "distribution_use": distribution_use,
            "compute_opt_in_required": compute_opt_in_required,
            "declared_license": copy.deepcopy(declared_license),
            "detected_license": copy.deepcopy(detected_license),
            "concluded_license": {
                "expression": None,
                "status": rule["concluded_fallback"],
                "reviewer_id": None,
                "reviewer_role": None,
                "concluded_at": None,
            },
            "source_lineage": {
                **copy.deepcopy(source_lineage),
                "retrieved_at": retrieved_dt.isoformat().replace("+00:00", "Z"),
            },
            "decision_owner": decision_owner,
            "evidence_condition": condition,
            "unverified_fields": unverified_fields,
            "approval_state": rule["default_approval_state"],
            "release_gate_status": rule["release_gate_effect"],
            "approval": None,
            "transition_history": [],
        }
        self._records[evidence_id] = stored
        self._component_keys.add(comp_key)
        return copy.deepcopy(stored)

    def record_conclusion(
        self,
        evidence_id: str,
        *,
        concluded_expression: str | None,
        reviewer_id: str | None,
        reviewer_role: str | None,
        concluded_at: str,
    ) -> dict[str, Any]:
        """Record concluded_license separately without mutating declared or detected evidence."""
        record = self._records.get(evidence_id)
        if record is None:
            raise LicenseIntakeError(
                LicenseErrorCode.UNKNOWN_EVIDENCE,
                f"unknown license evidence_id '{evidence_id}'",
            )
        if not reviewer_id or not str(reviewer_id).strip():
            raise LicenseIntakeError(
                LicenseErrorCode.MISSING_ISSUER,
                "conclusion requires a non-empty reviewer_id",
            )
        if reviewer_role not in self.spec["authorized_approver_roles"]:
            raise LicenseIntakeError(
                LicenseErrorCode.UNAUTHORIZED_ROLE,
                f"role '{reviewer_role}' is not authorized to record license conclusions",
            )
        concluded_dt = parse_utc_timestamp(concluded_at, "concluded_at")

        expr_clean = concluded_expression.strip() if isinstance(concluded_expression, str) else ""
        known_ids = set(self.spec["known_spdx_ids"])
        obsolete_ids = set(self.spec["obsolete_spdx_ids"])

        if (
            not expr_clean
            or expr_clean.upper() in SPECIAL_UNASSERTED_VALUES
            or expr_clean in obsolete_ids
            or expr_clean not in known_ids
        ):
            record["concluded_license"] = {
                "expression": None,
                "status": "unknown",
                "reviewer_id": str(reviewer_id).strip(),
                "reviewer_role": reviewer_role,
                "concluded_at": concluded_dt.isoformat().replace("+00:00", "Z"),
            }
            record["release_gate_status"] = "hold"
            return copy.deepcopy(record)

        text_present = bool(record["detected_license"].get("license_text_present", False))
        text_ref = record["source_lineage"].get("license_text_ref")
        if not text_present or not (isinstance(text_ref, str) and text_ref.strip()):
            raise LicenseIntakeError(
                LicenseErrorCode.MISSING_LICENSE_TEXT,
                "cannot conclude a concrete SPDX license while license text evidence is missing",
            )

        record["concluded_license"] = {
            "expression": expr_clean,
            "status": "concluded",
            "reviewer_id": str(reviewer_id).strip(),
            "reviewer_role": reviewer_role,
            "concluded_at": concluded_dt.isoformat().replace("+00:00", "Z"),
        }
        record["unverified_fields"] = [
            f for f in record["unverified_fields"] if f != "concluded_license"
        ]
        return copy.deepcopy(record)

    def transition_approval(
        self,
        evidence_id: str,
        *,
        to_state: str,
        issuer_id: str | None,
        issuer_role: str | None,
        issued_at: str,
        expires_at: str | None = None,
        rationale: str | None = None,
        exception_scope: str | None = None,
    ) -> dict[str, Any]:
        """Advance approval_state strictly according to the documented transition table."""
        record = self._records.get(evidence_id)
        if record is None:
            raise LicenseIntakeError(
                LicenseErrorCode.UNKNOWN_EVIDENCE,
                f"unknown license evidence_id '{evidence_id}'",
            )
        from_state = record["approval_state"]
        transition = self._transition_map.get((from_state, to_state))
        if transition is None:
            raise LicenseIntakeError(
                LicenseErrorCode.INVALID_TRANSITION,
                f"transition '{from_state}' -> '{to_state}' is not permitted",
            )

        if not issuer_id or not str(issuer_id).strip():
            raise LicenseIntakeError(
                LicenseErrorCode.MISSING_ISSUER,
                "approval transition requires a non-empty issuer_id",
            )
        if issuer_role not in transition["allowed_roles"]:
            raise LicenseIntakeError(
                LicenseErrorCode.UNAUTHORIZED_ROLE,
                f"role '{issuer_role}' cannot perform '{from_state}' -> '{to_state}'",
            )

        issued_dt = parse_utc_timestamp(issued_at, "issued_at")
        expires_iso: str | None = None
        if transition["requires_expiry"]:
            expires_dt = parse_utc_timestamp(expires_at, "expires_at")
            if expires_dt <= issued_dt:
                raise LicenseIntakeError(
                    LicenseErrorCode.INVALID_TIMESTAMP_ORDER,
                    "expires_at must be strictly after issued_at",
                )
            expires_iso = expires_dt.isoformat().replace("+00:00", "Z")

        if from_state == "authorized_exception" and to_state == "cleared":
            prior_approval = record.get("approval") or {}
            prior_exp = prior_approval.get("expires_at")
            if prior_exp is not None:
                prior_exp_dt = parse_utc_timestamp(prior_exp, "prior_expires_at")
                if prior_exp_dt <= issued_dt:
                    raise LicenseIntakeError(
                        LicenseErrorCode.EXPIRED_APPROVAL,
                        "authorized_exception expired before release clearance",
                    )

        if to_state in ("authorized_exception", "rejected"):
            if not rationale or not str(rationale).strip():
                raise LicenseIntakeError(
                    LicenseErrorCode.MISSING_RATIONALE,
                    f"transition to '{to_state}' requires a non-empty rationale",
                )
        if to_state == "authorized_exception" and (
            not exception_scope or not str(exception_scope).strip()
        ):
            raise LicenseIntakeError(
                LicenseErrorCode.INVALID_SCHEMA,
                "authorized_exception requires an explicit exception_scope",
            )

        if transition["requires_concluded_license"]:
            concluded = record["concluded_license"]
            if concluded.get("status") != "concluded" or not concluded.get("expression"):
                raise LicenseIntakeError(
                    LicenseErrorCode.UNRESOLVED_LICENSE,
                    "cannot clear release gate while concluded_license is unknown or unresolved",
                )
            text_present = bool(record["detected_license"].get("license_text_present", False))
            text_ref = record["source_lineage"].get("license_text_ref")
            if not text_present or not (isinstance(text_ref, str) and text_ref.strip()):
                raise LicenseIntakeError(
                    LicenseErrorCode.MISSING_LICENSE_TEXT,
                    "cannot clear release gate without verified license text",
                )

        approval_payload = {
            "state": to_state,
            "issuer_id": str(issuer_id).strip(),
            "issuer_role": issuer_role,
            "issued_at": issued_dt.isoformat().replace("+00:00", "Z"),
            "expires_at": expires_iso,
            "rationale": str(rationale).strip() if rationale else None,
            "exception_scope": str(exception_scope).strip() if exception_scope else None,
        }
        record["approval_state"] = to_state
        record["approval"] = approval_payload
        record["transition_history"].append(
            {"from_state": from_state, "to_state": to_state, **approval_payload}
        )
        if to_state == "cleared":
            record["release_gate_status"] = "cleared"
        elif to_state == "rejected":
            record["release_gate_status"] = "blocked"
        else:
            record["release_gate_status"] = "hold"
        return copy.deepcopy(record)

    def evaluate_release_gate(
        self,
        entry_or_id: str | dict[str, Any],
        *,
        evaluation_time_utc: str,
    ) -> ReleaseGateVerdict:
        """Evaluate release-gate clearance fail closed for a stored or synthetic entry."""
        if isinstance(entry_or_id, str):
            entry = self.get(entry_or_id)
        elif isinstance(entry_or_id, dict):
            entry = entry_or_id
        else:
            raise LicenseIntakeError(
                LicenseErrorCode.INVALID_SCHEMA,
                "release-gate evaluation expects an evidence_id or dict entry",
            )

        concluded = entry.get("concluded_license") or {}
        concluded_status = str(concluded.get("status") or "unknown")
        approval_state = str(entry.get("approval_state") or "unknown")

        try:
            eval_dt = parse_utc_timestamp(evaluation_time_utc, "evaluation_time_utc")
        except LicenseIntakeError:
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code=LicenseErrorCode.INVALID_TIMESTAMP.value,
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        valid_states = set(self.spec["approval_states"])
        if approval_state not in valid_states or approval_state == "unknown":
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code="unknown_approval_state",
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        if approval_state == "rejected":
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="blocked",
                reason_code="approval_rejected",
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        if approval_state != "cleared":
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code="approval_not_cleared",
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        approval = entry.get("approval")
        if not isinstance(approval, dict):
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code=LicenseErrorCode.MISSING_ISSUER.value,
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        issuer_id = approval.get("issuer_id")
        issuer_role = approval.get("issuer_role")
        if (
            not isinstance(issuer_id, str)
            or not issuer_id.strip()
            or issuer_role not in self.spec["authorized_approver_roles"]
        ):
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code=LicenseErrorCode.MISSING_ISSUER.value,
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        try:
            issued_dt = parse_utc_timestamp(approval.get("issued_at"), "issued_at")
            expires_dt = parse_utc_timestamp(approval.get("expires_at"), "expires_at")
        except LicenseIntakeError:
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code=LicenseErrorCode.EXPIRED_APPROVAL.value,
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        if expires_dt <= issued_dt or expires_dt <= eval_dt or eval_dt < issued_dt:
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code=LicenseErrorCode.EXPIRED_APPROVAL.value,
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        concluded_expr = concluded.get("expression")
        if (
            concluded_status != "concluded"
            or not isinstance(concluded_expr, str)
            or not concluded_expr.strip()
            or concluded_expr.strip().upper() in SPECIAL_UNASSERTED_VALUES
            or concluded_expr.strip() in set(self.spec["obsolete_spdx_ids"])
            or concluded_expr.strip() not in set(self.spec["known_spdx_ids"])
        ):
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code=LicenseErrorCode.UNRESOLVED_LICENSE.value,
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        detected = entry.get("detected_license") or {}
        lineage = entry.get("source_lineage") or {}
        text_ref = lineage.get("license_text_ref")
        if not bool(detected.get("license_text_present", False)) or not (
            isinstance(text_ref, str) and text_ref.strip()
        ):
            return ReleaseGateVerdict(
                cleared=False,
                gate_status="hold",
                reason_code=LicenseErrorCode.MISSING_LICENSE_TEXT.value,
                approval_state=approval_state,
                concluded_status=concluded_status,
                catalog_fact_preserved=True,
            )

        return ReleaseGateVerdict(
            cleared=True,
            gate_status="cleared",
            reason_code="release_gate_cleared",
            approval_state=approval_state,
            concluded_status=concluded_status,
            catalog_fact_preserved=True,
        )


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


def parse_evidence_table_from_doc(doc_text: str) -> list[dict[str, Any]]:
    """Parse the marker-delimited license-evidence-table from docs/security/licenses.md."""
    rows = _extract_marked_table(doc_text, "license-evidence-table", expected_cols=12)
    return [
        {
            "component_id": cells[0],
            "version": cells[1],
            "platform": cells[2],
            "declared_expression": cells[3],
            "detected_expressions": [c.strip() for c in cells[4].split(",") if c.strip()],
            "concluded_expression": cells[5],
            "evidence_condition": cells[6],
            "distribution_use": cells[7],
            "source_ref": cells[8],
            "decision_owner": cells[9],
            "approval_state": cells[10],
            "release_gate_status": cells[11],
        }
        for cells in rows
    ]


def parse_compatibility_rules_from_doc(doc_text: str) -> list[dict[str, Any]]:
    """Parse the marker-delimited compatibility-rules table from docs/security/licenses.md."""
    rows = _extract_marked_table(doc_text, "compatibility-rules", expected_cols=6)
    return [
        {
            "evidence_condition": cells[0],
            "concluded_fallback": cells[1],
            "default_approval_state": cells[2],
            "auto_clear_allowed": cells[3] == "true",
            "requires_authorized_approval": cells[4] == "true",
            "release_gate_effect": cells[5],
        }
        for cells in rows
    ]


def parse_approval_transitions_from_doc(doc_text: str) -> list[dict[str, Any]]:
    """Parse the marker-delimited approval-transitions table from docs/security/licenses.md."""
    rows = _extract_marked_table(doc_text, "approval-transitions", expected_cols=6)
    return [
        {
            "from_state": cells[0],
            "to_state": cells[1],
            "allowed_roles": [c.strip() for c in cells[2].split(",") if c.strip()],
            "requires_issuer": cells[3] == "true",
            "requires_expiry": cells[4] == "true",
            "requires_concluded_license": cells[5] == "true",
        }
        for cells in rows
    ]
