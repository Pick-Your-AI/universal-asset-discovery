"""Hardware generations catalog contract (UAD-E08-WP06-T01, #531).

Specifies vendor-scoped technical generation claims with controlled vocabulary
and source dates, independent of launch dates and product family.
``hardware_catalog`` stores products/revisions and provenance only — never
individual unit serials or user/device observations. Unproven specs and
licensing states stay explicit, unverified generations remain ``unknown``,
vendor marketing names never overwrite technical generation claims, and
unapproved source bytes are never published.

Standard library only (Python 3.12+). Documents conform to
``hardware-generations.schema.json``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
from typing import Any
import uuid

CONTRACT_VERSION = "1.0.0"
COLLECTION = "hardware_catalog"
GENERATION_NAMESPACE = uuid.UUID("4c8e2a91-6b3f-4d17-9e52-8a7c3f1d904b")

VALID_VOCABULARIES = (
    "microarchitecture",
    "silicon_generation",
    "bus_generation",
    "compute_architecture",
    "vendor_technical_taxonomy",
)
VALID_SUBJECT_TYPES = ("product_model", "hardware_revision")
VALID_VERIFICATION_STATES = ("verified", "unverified", "unknown")
VALID_LICENSE_STATES = (
    "verified",
    "unverified",
    "proprietary",
    "open",
    "restricted",
    "unknown",
)
VALID_SOURCE_APPROVAL_STATES = ("approved", "synthetic", "unapproved", "unknown")
VALID_CLAIM_STATUSES = ("active", "superseded", "retracted")

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_UTC_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

RAW_SOURCE_BYTE_KEYS = frozenset(
    {
        "raw_source_bytes",
        "source_bytes",
        "unapproved_source_bytes",
        "publish_source_bytes",
        "raw_payload",
        "raw_value",
        "raw_bytes",
        "source_payload_bytes",
    }
)

FORBIDDEN_KEYS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "physical_serial",
        "unit_id",
        "unit",
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "principal_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "installed_at",
        "host_id",
        "hostname",
        "mac_address",
        "ip_addr",
        "email",
        "owner",
        "account_id",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
    }
)

FORBIDDEN_KEY_SUBSTRINGS = (
    "serial",
    "unit_",
    "_unit",
    "tenant",
    "device",
    "install",
    "owner",
    "account",
    "hostname",
    "mac_address",
    "ip_addr",
    "email",
    "user_",
    "_user",
    "observation",
)

DOCUMENT_FIELDS = frozenset(
    {
        "contract_version",
        "collection",
        "vendor_id",
        "subject_type",
        "subject_id",
        "product_family_id",
        "launch_date",
        "generation_status",
        "effective_generation",
        "resolved_generation",
        "technical_claims",
        "marketing_names",
        "spec_claims",
        "published",
    }
)

RESOLVED_GEN_FIELDS = frozenset(
    {"generation_id", "vendor_id", "vocabulary", "generation_code", "canonical_label"}
)
EVIDENCE_FIELDS = frozenset({"source_id", "recorded_at", "evidence_ref"})
SPEC_CLAIM_FIELDS = frozenset({"field", "value", "verification_state", "license_state"})
TECH_CLAIM_FIELDS = frozenset(
    {
        "claim_id",
        "vendor_id",
        "generation_id",
        "vocabulary",
        "generation_code",
        "source_id",
        "source_date",
        "observed_at",
        "valid_from",
        "valid_until",
        "launch_date",
        "verification_state",
        "license_state",
        "source_approval_state",
        "status",
        "supersedes_claim_id",
        "superseded_by",
        "evidence",
        "spec_claims",
    }
)
MARKETING_FIELDS = frozenset(
    {
        "claim_id",
        "vendor_id",
        "marketing_name",
        "source_id",
        "source_date",
        "verification_state",
        "source_approval_state",
        "evidence",
    }
)


class HardwareGenerationError(ValueError):
    """Raised when a hardware generation document or payload violates contract."""


def _walk_keys(payload: Any, predicate: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key)
            if value is not None and predicate(key_str, key_str.lower()):
                found.append(key_str)
            found.extend(_walk_keys(value, predicate))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(_walk_keys(item, predicate))
    return sorted(set(found))


def find_raw_source_byte_keys(payload: Any) -> list[str]:
    """Recursively detect raw or unapproved source-byte keys."""
    return _walk_keys(
        payload,
        lambda _raw, lowered: lowered in RAW_SOURCE_BYTE_KEYS
        or "source_bytes" in lowered
        or "raw_bytes" in lowered,
    )


def find_forbidden_keys(payload: Any) -> list[str]:
    """Recursively detect unit serial, tenant, device, or observation keys."""
    return _walk_keys(
        payload,
        lambda _raw, lowered: lowered in FORBIDDEN_KEYS
        or any(token in lowered for token in FORBIDDEN_KEY_SUBSTRINGS),
    )


def compute_generation_id(vendor_id: str, vocabulary: str, generation_code: str) -> str:
    """Compute deterministic vendor-scoped UUID5 for a generation definition."""
    return str(
        uuid.uuid5(
            GENERATION_NAMESPACE,
            f"{vendor_id}\x1f{vocabulary}\x1f{generation_code}",
        )
    )


def parse_iso_instant(value: Any) -> datetime | None:
    """Parse ISO-8601 date (YYYY-MM-DD) or UTC timestamp (...Z) into UTC datetime."""
    if not isinstance(value, str):
        return None
    if _ISO_DATE_RE.fullmatch(value):
        try:
            parsed_date = datetime.strptime(value, "%Y-%m-%d").date()
        except ValueError:
            return None
        return datetime(
            parsed_date.year,
            parsed_date.month,
            parsed_date.day,
            tzinfo=timezone.utc,
        )
    if _ISO_UTC_DT_RE.fullmatch(value):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _non_empty_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _refuse(reason: str, **extra: Any) -> dict[str, Any]:
    result: dict[str, Any] = {"disposition": "refused", "reason": reason}
    result.update(extra)
    return result


def _validate_evidence_list(evidence: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if not isinstance(evidence, list) or not evidence:
        return None, "missing_evidence"
    normalized: list[dict[str, Any]] = []
    for item in evidence:
        if not isinstance(item, dict):
            return None, "invalid_evidence_shape"
        if set(item) - EVIDENCE_FIELDS:
            return None, "invalid_evidence_shape"
        source_id = _non_empty_str(item.get("source_id"))
        evidence_ref = _non_empty_str(item.get("evidence_ref"))
        recorded_at = item.get("recorded_at")
        if not source_id or not evidence_ref or parse_iso_instant(recorded_at) is None:
            return None, "invalid_evidence_shape"
        normalized.append(
            {
                "source_id": source_id,
                "recorded_at": recorded_at,
                "evidence_ref": evidence_ref,
            }
        )
    return normalized, None


def _validate_spec_claims(spec_claims: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    if spec_claims is None:
        return [], None
    if not isinstance(spec_claims, list):
        return None, "invalid_spec_claims"
    normalized: list[dict[str, Any]] = []
    for item in spec_claims:
        if not isinstance(item, dict):
            return None, "invalid_spec_claims"
        if set(item) - SPEC_CLAIM_FIELDS:
            return None, "invalid_spec_claims"
        field_name = _non_empty_str(item.get("field"))
        if not field_name or "value" not in item:
            return None, "invalid_spec_claims"
        ver = item.get("verification_state", "unverified")
        lic = item.get("license_state", "unverified")
        if ver not in VALID_VERIFICATION_STATES or lic not in VALID_LICENSE_STATES:
            return None, "invalid_spec_claims"
        normalized.append(
            {
                "field": field_name,
                "value": item["value"],
                "verification_state": ver,
                "license_state": lic,
            }
        )
    return normalized, None


def _in_validity_window(claim: dict[str, Any], at: str | None) -> bool:
    if at is None:
        return True
    at_dt = parse_iso_instant(at)
    if at_dt is None:
        return False
    valid_from = claim.get("valid_from")
    valid_until = claim.get("valid_until")
    if valid_from is not None:
        vf_dt = parse_iso_instant(valid_from)
        if vf_dt is None or at_dt < vf_dt:
            return False
    if valid_until is not None:
        vu_dt = parse_iso_instant(valid_until)
        if vu_dt is None or at_dt >= vu_dt:
            return False
    return True


def _validate_iso_optional(value: Any) -> bool:
    return value is None or parse_iso_instant(value) is not None


def _validate_claim_entry(claim: Any, idx: int) -> list[str]:
    problems: list[str] = []
    prefix = f"technical_claims[{idx}]"
    if not isinstance(claim, dict):
        return [f"{prefix}: must be an object"]
    extra = sorted(set(claim) - TECH_CLAIM_FIELDS)
    if extra:
        problems.append(f"{prefix}: unknown fields {', '.join(extra)}")
    missing = sorted(TECH_CLAIM_FIELDS - set(claim))
    if missing:
        problems.append(f"{prefix}: missing fields {', '.join(missing)}")
        return problems
    for req in ("claim_id", "vendor_id", "generation_code", "source_id"):
        if not _non_empty_str(claim.get(req)):
            problems.append(f"{prefix}: {req} must be a non-empty string")
    if not isinstance(claim.get("generation_id"), str) or not _UUID_RE.fullmatch(claim["generation_id"]):
        problems.append(f"{prefix}: generation_id must be a UUID")
    if claim.get("vocabulary") not in VALID_VOCABULARIES:
        problems.append(f"{prefix}: invalid vocabulary")
    if parse_iso_instant(claim.get("source_date")) is None:
        problems.append(f"{prefix}: source_date must be ISO-8601 date or UTC datetime")
    for opt in ("observed_at", "valid_from", "valid_until", "launch_date"):
        if not _validate_iso_optional(claim.get(opt)):
            problems.append(f"{prefix}: {opt} must be ISO-8601 date/UTC datetime or null")
    if claim.get("verification_state") not in VALID_VERIFICATION_STATES:
        problems.append(f"{prefix}: invalid verification_state")
    if claim.get("license_state") not in VALID_LICENSE_STATES:
        problems.append(f"{prefix}: invalid license_state")
    if claim.get("source_approval_state") not in VALID_SOURCE_APPROVAL_STATES:
        problems.append(f"{prefix}: invalid source_approval_state")
    if claim.get("status") not in VALID_CLAIM_STATUSES:
        problems.append(f"{prefix}: invalid status")
    for link_field in ("supersedes_claim_id", "superseded_by"):
        val = claim.get(link_field)
        if val is not None and not _non_empty_str(val):
            problems.append(f"{prefix}: {link_field} must be non-empty string or null")
    _, ev_err = _validate_evidence_list(claim.get("evidence"))
    if ev_err:
        problems.append(f"{prefix}: {ev_err}")
    _, sc_err = _validate_spec_claims(claim.get("spec_claims"))
    if sc_err:
        problems.append(f"{prefix}: {sc_err}")
    return problems


def _validate_marketing_entry(entry: Any, idx: int) -> list[str]:
    problems: list[str] = []
    prefix = f"marketing_names[{idx}]"
    if not isinstance(entry, dict):
        return [f"{prefix}: must be an object"]
    extra = sorted(set(entry) - MARKETING_FIELDS)
    if extra:
        problems.append(f"{prefix}: unknown fields {', '.join(extra)}")
    missing = sorted(MARKETING_FIELDS - set(entry))
    if missing:
        problems.append(f"{prefix}: missing fields {', '.join(missing)}")
        return problems
    for req in ("claim_id", "vendor_id", "marketing_name", "source_id"):
        if not _non_empty_str(entry.get(req)):
            problems.append(f"{prefix}: {req} must be a non-empty string")
    if parse_iso_instant(entry.get("source_date")) is None:
        problems.append(f"{prefix}: source_date must be ISO-8601 date or UTC datetime")
    if entry.get("verification_state") not in VALID_VERIFICATION_STATES:
        problems.append(f"{prefix}: invalid verification_state")
    if entry.get("source_approval_state") not in VALID_SOURCE_APPROVAL_STATES:
        problems.append(f"{prefix}: invalid source_approval_state")
    _, ev_err = _validate_evidence_list(entry.get("evidence"))
    if ev_err:
        problems.append(f"{prefix}: {ev_err}")
    return problems


def validate_document(document: Any) -> list[str]:
    """Validate a hardware-generations catalog document against the v1 contract."""
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["document must be an object"]
    raw_bytes = find_raw_source_byte_keys(document)
    if raw_bytes:
        problems.append("raw source byte keys forbidden: " + ", ".join(raw_bytes))
    forbidden = find_forbidden_keys(document)
    if forbidden:
        problems.append("forbidden keys: " + ", ".join(forbidden))
    extra = sorted(set(document) - DOCUMENT_FIELDS)
    if extra:
        problems.append(f"unknown document fields: {', '.join(extra)}")
    missing = sorted(DOCUMENT_FIELDS - set(document))
    if missing:
        problems.append(f"missing document fields: {', '.join(missing)}")
        return problems
    if document.get("contract_version") != CONTRACT_VERSION:
        problems.append(f"contract_version must be {CONTRACT_VERSION!r}")
    if document.get("collection") != COLLECTION:
        problems.append(f"collection must be {COLLECTION!r}")
    if not _non_empty_str(document.get("vendor_id")):
        problems.append("vendor_id must be a non-empty string")
    if document.get("subject_type") not in VALID_SUBJECT_TYPES:
        problems.append("invalid subject_type")
    if not _non_empty_str(document.get("subject_id")):
        problems.append("subject_id must be a non-empty string")
    pf_id = document.get("product_family_id")
    if pf_id is not None and not _non_empty_str(pf_id):
        problems.append("product_family_id must be non-empty string or null")
    if not _validate_iso_optional(document.get("launch_date")):
        problems.append("launch_date must be ISO-8601 date/UTC datetime or null")
    gen_status = document.get("generation_status")
    if gen_status not in ("verified", "unknown", "disputed"):
        problems.append("invalid generation_status")
    resolved = document.get("resolved_generation")
    effective = document.get("effective_generation")
    if gen_status == "verified":
        if not isinstance(resolved, dict) or set(resolved) != RESOLVED_GEN_FIELDS:
            problems.append("resolved_generation must be a complete object when verified")
        else:
            if not _UUID_RE.fullmatch(str(resolved.get("generation_id", ""))):
                problems.append("resolved_generation.generation_id must be a UUID")
            if resolved.get("vocabulary") not in VALID_VOCABULARIES:
                problems.append("resolved_generation.vocabulary invalid")
            if effective != resolved.get("generation_code"):
                problems.append("effective_generation must match resolved_generation.generation_code")
    else:
        if resolved is not None:
            problems.append("resolved_generation must be null when generation_status is not verified")
        if effective != "unknown":
            problems.append("effective_generation must be 'unknown' when not verified")
    tech_claims = document.get("technical_claims")
    if not isinstance(tech_claims, list):
        problems.append("technical_claims must be an array")
    else:
        for idx, item in enumerate(tech_claims):
            problems.extend(_validate_claim_entry(item, idx))
    marketing = document.get("marketing_names")
    if not isinstance(marketing, list):
        problems.append("marketing_names must be an array")
    else:
        for idx, item in enumerate(marketing):
            problems.extend(_validate_marketing_entry(item, idx))
    _, sc_err = _validate_spec_claims(document.get("spec_claims"))
    if sc_err:
        problems.append(sc_err)
    if not isinstance(document.get("published"), bool):
        problems.append("published must be boolean")
    return problems


@dataclass
class _SubjectState:
    vendor_id: str
    subject_type: str
    subject_id: str
    product_family_id: str | None = None
    launch_date: str | None = None
    technical_claims: list[dict[str, Any]] = field(default_factory=list)
    marketing_names: list[dict[str, Any]] = field(default_factory=list)
    published: bool = False


@dataclass
class HardwareGenerationCatalogStore:
    """In-memory vendor-scoped hardware generation catalog ledger."""

    definitions: dict[str, dict[str, Any]] = field(default_factory=dict)
    _definition_index: dict[tuple[str, str, str], str] = field(default_factory=dict)
    _subjects: dict[tuple[str, str], _SubjectState] = field(default_factory=dict)

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a single catalog operation and return disposition + record."""
        if not isinstance(operation, dict):
            return _refuse("invalid_operation")

        raw_bytes = find_raw_source_byte_keys(operation)
        if raw_bytes:
            return _refuse("unapproved_source_bytes_refused", forbidden_fields=raw_bytes)

        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return _refuse("forbidden_unit_or_tenant_identifier", forbidden_fields=forbidden)

        op_name = operation.get("operation")
        if op_name != "resolve_generation":
            target_collection = operation.get("target_collection", COLLECTION)
            if target_collection != COLLECTION:
                return _refuse("forbidden_target_collection")

        handlers = {
            "register_generation_definition": self.register_generation_definition,
            "record_generation_claim": self.record_generation_claim,
            "record_marketing_name": self.record_marketing_name,
            "publish_generation_record": self.publish_generation_record,
            "resolve_generation": self.resolve_generation,
        }
        handler = handlers.get(op_name)
        if handler is None:
            return _refuse("unknown_operation")
        return handler(operation)

    def register_generation_definition(self, op: dict[str, Any]) -> dict[str, Any]:
        vendor_id = _non_empty_str(op.get("vendor_id"))
        vocabulary = op.get("vocabulary")
        generation_code = _non_empty_str(op.get("generation_code"))
        canonical_label = _non_empty_str(op.get("canonical_label"))
        source_id = _non_empty_str(op.get("source_id"))
        source_date = op.get("source_date")

        if not vendor_id or not generation_code or not canonical_label or not source_id:
            return _refuse("invalid_generation_definition")
        if vocabulary not in VALID_VOCABULARIES:
            return _refuse("invalid_vocabulary")
        if parse_iso_instant(source_date) is None:
            return _refuse("invalid_source_date")
        if not _validate_iso_optional(op.get("launch_date")):
            return _refuse("invalid_launch_date")

        verification_state = op.get("verification_state", "unverified")
        license_state = op.get("license_state", "unverified")
        source_approval_state = op.get("source_approval_state", "unapproved")
        if (
            verification_state not in VALID_VERIFICATION_STATES
            or license_state not in VALID_LICENSE_STATES
            or source_approval_state not in VALID_SOURCE_APPROVAL_STATES
        ):
            return _refuse("invalid_generation_definition")

        evidence, ev_err = _validate_evidence_list(op.get("evidence"))
        if ev_err:
            return _refuse(ev_err)
        spec_claims, sc_err = _validate_spec_claims(op.get("spec_claims"))
        if sc_err:
            return _refuse(sc_err)

        scope_key = (vendor_id, vocabulary, generation_code)
        if scope_key in self._definition_index:
            return _refuse("duplicate_generation_definition")

        generation_id = compute_generation_id(vendor_id, vocabulary, generation_code)
        record = {
            "generation_id": generation_id,
            "vendor_id": vendor_id,
            "vocabulary": vocabulary,
            "generation_code": generation_code,
            "canonical_label": canonical_label,
            "source_id": source_id,
            "source_date": source_date,
            "launch_date": op.get("launch_date"),
            "verification_state": verification_state,
            "license_state": license_state,
            "source_approval_state": source_approval_state,
            "evidence": evidence,
            "spec_claims": spec_claims,
        }
        self.definitions[generation_id] = record
        self._definition_index[scope_key] = generation_id
        return {"disposition": "accepted", "reason": "ok", "definition": copy.deepcopy(record)}

    def _get_or_create_subject(
        self,
        vendor_id: str,
        subject_type: str,
        subject_id: str,
        product_family_id: str | None,
        launch_date: str | None,
    ) -> _SubjectState:
        key = (vendor_id, subject_id)
        subj = self._subjects.get(key)
        if subj is None:
            subj = _SubjectState(
                vendor_id=vendor_id,
                subject_type=subject_type,
                subject_id=subject_id,
                product_family_id=product_family_id,
                launch_date=launch_date,
            )
            self._subjects[key] = subj
        else:
            if subj.product_family_id is None and product_family_id is not None:
                subj.product_family_id = product_family_id
            if subj.launch_date is None and launch_date is not None:
                subj.launch_date = launch_date
        return subj

    def record_generation_claim(self, op: dict[str, Any]) -> dict[str, Any]:
        claim_id = _non_empty_str(op.get("claim_id"))
        vendor_id = _non_empty_str(op.get("vendor_id"))
        subject_type = op.get("subject_type")
        subject_id = _non_empty_str(op.get("subject_id"))
        vocabulary = op.get("vocabulary")
        generation_code = _non_empty_str(op.get("generation_code"))
        source_id = _non_empty_str(op.get("source_id"))
        source_date = op.get("source_date")

        if not claim_id or not vendor_id or not subject_id or not generation_code or not source_id:
            return _refuse("invalid_claim_shape")
        if subject_type not in VALID_SUBJECT_TYPES:
            return _refuse("invalid_claim_shape")
        if vocabulary not in VALID_VOCABULARIES:
            return _refuse("invalid_vocabulary")
        source_dt = parse_iso_instant(source_date)
        if source_dt is None:
            return _refuse("invalid_source_date")

        for opt in ("observed_at", "valid_from", "valid_until", "launch_date"):
            if not _validate_iso_optional(op.get(opt)):
                return _refuse("invalid_claim_shape")
        valid_from = op.get("valid_from")
        valid_until = op.get("valid_until")
        if valid_from is not None and valid_until is not None:
            if parse_iso_instant(valid_from) >= parse_iso_instant(valid_until):  # type: ignore[operator]
                return _refuse("invalid_validity_window")

        product_family_id = op.get("product_family_id")
        if product_family_id is not None and not _non_empty_str(product_family_id):
            return _refuse("invalid_claim_shape")

        verification_state = op.get("verification_state", "unverified")
        license_state = op.get("license_state", "unverified")
        source_approval_state = op.get("source_approval_state", "unapproved")
        if (
            verification_state not in VALID_VERIFICATION_STATES
            or license_state not in VALID_LICENSE_STATES
            or source_approval_state not in VALID_SOURCE_APPROVAL_STATES
        ):
            return _refuse("invalid_claim_shape")

        evidence, ev_err = _validate_evidence_list(op.get("evidence"))
        if ev_err:
            return _refuse(ev_err)
        spec_claims, sc_err = _validate_spec_claims(op.get("spec_claims"))
        if sc_err:
            return _refuse(sc_err)

        explicit_gen_id = op.get("generation_id")
        if explicit_gen_id is not None:
            defn = self.definitions.get(explicit_gen_id)
            if defn is None:
                return _refuse("unknown_generation_definition")
            if defn["vendor_id"] != vendor_id:
                return _refuse("vendor_scope_mismatch")
            if defn["vocabulary"] != vocabulary or defn["generation_code"] != generation_code:
                return _refuse("generation_definition_mismatch")
            generation_id = explicit_gen_id
        else:
            generation_id = self._definition_index.get((vendor_id, vocabulary, generation_code))
            if generation_id is None:
                return _refuse("unknown_generation_definition")

        subj = self._subjects.get((vendor_id, subject_id))
        if subj is not None and any(
            c["claim_id"] == claim_id for c in subj.technical_claims
        ):
            return _refuse("duplicate_claim")

        supersedes_id = op.get("supersedes_claim_id")
        superseded_claim: dict[str, Any] | None = None
        if supersedes_id is not None:
            if not _non_empty_str(supersedes_id) or subj is None:
                return _refuse("unknown_superseded_claim")
            for existing in subj.technical_claims:
                if existing["claim_id"] == supersedes_id:
                    superseded_claim = existing
                    break
            if superseded_claim is None:
                return _refuse("unknown_superseded_claim")
            prev_dt = parse_iso_instant(superseded_claim["source_date"])
            if prev_dt is not None and source_dt < prev_dt:
                return _refuse("source_date_regression")

        subj = self._get_or_create_subject(
            vendor_id,
            subject_type,
            subject_id,
            product_family_id,
            op.get("launch_date"),
        )
        if superseded_claim is not None:
            superseded_claim["status"] = "superseded"
            superseded_claim["superseded_by"] = claim_id

        claim_record = {
            "claim_id": claim_id,
            "vendor_id": vendor_id,
            "generation_id": generation_id,
            "vocabulary": vocabulary,
            "generation_code": generation_code,
            "source_id": source_id,
            "source_date": source_date,
            "observed_at": op.get("observed_at"),
            "valid_from": valid_from,
            "valid_until": valid_until,
            "launch_date": op.get("launch_date"),
            "verification_state": verification_state,
            "license_state": license_state,
            "source_approval_state": source_approval_state,
            "status": "active",
            "supersedes_claim_id": supersedes_id,
            "superseded_by": None,
            "evidence": evidence,
            "spec_claims": spec_claims,
        }
        subj.technical_claims.append(claim_record)
        return {"disposition": "accepted", "reason": "ok", "record": self.to_document(vendor_id, subject_id)}

    def record_marketing_name(self, op: dict[str, Any]) -> dict[str, Any]:
        claim_id = _non_empty_str(op.get("claim_id"))
        vendor_id = _non_empty_str(op.get("vendor_id"))
        subject_type = op.get("subject_type")
        subject_id = _non_empty_str(op.get("subject_id"))
        marketing_name = _non_empty_str(op.get("marketing_name"))
        source_id = _non_empty_str(op.get("source_id"))
        source_date = op.get("source_date")

        if not claim_id or not vendor_id or not subject_id or not marketing_name or not source_id:
            return _refuse("invalid_marketing_claim")
        if subject_type not in VALID_SUBJECT_TYPES:
            return _refuse("invalid_marketing_claim")
        if parse_iso_instant(source_date) is None:
            return _refuse("invalid_source_date")
        if not _validate_iso_optional(op.get("launch_date")):
            return _refuse("invalid_marketing_claim")

        product_family_id = op.get("product_family_id")
        if product_family_id is not None and not _non_empty_str(product_family_id):
            return _refuse("invalid_marketing_claim")

        verification_state = op.get("verification_state", "unverified")
        source_approval_state = op.get("source_approval_state", "unapproved")
        if (
            verification_state not in VALID_VERIFICATION_STATES
            or source_approval_state not in VALID_SOURCE_APPROVAL_STATES
        ):
            return _refuse("invalid_marketing_claim")

        evidence, ev_err = _validate_evidence_list(op.get("evidence"))
        if ev_err:
            return _refuse(ev_err)

        subj = self._subjects.get((vendor_id, subject_id))
        if subj is not None and any(
            m["claim_id"] == claim_id for m in subj.marketing_names
        ):
            return _refuse("duplicate_claim")

        subj = self._get_or_create_subject(
            vendor_id,
            subject_type,
            subject_id,
            product_family_id,
            op.get("launch_date"),
        )
        subj.marketing_names.append(
            {
                "claim_id": claim_id,
                "vendor_id": vendor_id,
                "marketing_name": marketing_name,
                "source_id": source_id,
                "source_date": source_date,
                "verification_state": verification_state,
                "source_approval_state": source_approval_state,
                "evidence": evidence,
            }
        )
        return {"disposition": "accepted", "reason": "ok", "record": self.to_document(vendor_id, subject_id)}

    def publish_generation_record(self, op: dict[str, Any]) -> dict[str, Any]:
        vendor_id = _non_empty_str(op.get("vendor_id"))
        subject_id = _non_empty_str(op.get("subject_id"))
        if not vendor_id or not subject_id:
            return _refuse("unknown_subject")
        subj = self._subjects.get((vendor_id, subject_id))
        if subj is None:
            return _refuse("unknown_subject")

        active_claims = [c for c in subj.technical_claims if c["status"] == "active"]
        if any(c["source_approval_state"] == "unapproved" for c in active_claims) or any(
            m["source_approval_state"] == "unapproved" for m in subj.marketing_names
        ):
            return _refuse("unapproved_source_refused")
        for claim in active_claims:
            defn = self.definitions.get(claim["generation_id"])
            if defn and defn["source_approval_state"] == "unapproved":
                return _refuse("unapproved_source_refused")

        subj.published = True
        return {"disposition": "accepted", "reason": "ok", "record": self.to_document(vendor_id, subject_id)}

    def resolve_generation(self, op: dict[str, Any]) -> dict[str, Any]:
        vendor_id = _non_empty_str(op.get("vendor_id"))
        subject_id = _non_empty_str(op.get("subject_id"))
        vocabulary = op.get("vocabulary")
        at = op.get("at")
        if not vendor_id or not subject_id:
            return _refuse("unknown_subject")
        if vocabulary is not None and vocabulary not in VALID_VOCABULARIES:
            return _refuse("invalid_vocabulary")
        if at is not None and parse_iso_instant(at) is None:
            return _refuse("invalid_query_date")
        if (vendor_id, subject_id) not in self._subjects:
            return _refuse("unknown_subject")
        doc = self.to_document(vendor_id, subject_id, vocabulary=vocabulary, at=at)
        return {"disposition": "accepted", "reason": "ok", "record": doc}

    def to_document(
        self,
        vendor_id: str,
        subject_id: str,
        *,
        vocabulary: str | None = None,
        at: str | None = None,
    ) -> dict[str, Any]:
        """Build a schema-conformant document for one vendor-scoped subject."""
        subj = self._subjects[(vendor_id, subject_id)]
        active_verified = [
            claim
            for claim in subj.technical_claims
            if claim["status"] == "active"
            and claim["verification_state"] == "verified"
            and (vocabulary is None or claim["vocabulary"] == vocabulary)
            and _in_validity_window(claim, at)
        ]
        distinct_targets = {
            (c["generation_id"], c["vocabulary"], c["generation_code"])
            for c in active_verified
        }
        if not active_verified:
            generation_status = "unknown"
            effective_generation = "unknown"
            resolved_generation = None
        elif len(distinct_targets) == 1:
            gen_id, voc, gen_code = next(iter(distinct_targets))
            defn = self.definitions.get(gen_id)
            canonical_label = defn["canonical_label"] if defn else gen_code
            generation_status = "verified"
            effective_generation = gen_code
            resolved_generation = {
                "generation_id": gen_id,
                "vendor_id": vendor_id,
                "vocabulary": voc,
                "generation_code": gen_code,
                "canonical_label": canonical_label,
            }
        else:
            generation_status = "disputed"
            effective_generation = "unknown"
            resolved_generation = None

        aggregated_specs: list[dict[str, Any]] = []
        for claim in subj.technical_claims:
            if claim["status"] == "active":
                aggregated_specs.extend(dict(spec) for spec in claim["spec_claims"])

        return {
            "contract_version": CONTRACT_VERSION,
            "collection": COLLECTION,
            "vendor_id": subj.vendor_id,
            "subject_type": subj.subject_type,
            "subject_id": subj.subject_id,
            "product_family_id": subj.product_family_id,
            "launch_date": subj.launch_date,
            "generation_status": generation_status,
            "effective_generation": effective_generation,
            "resolved_generation": resolved_generation,
            "technical_claims": copy.deepcopy(subj.technical_claims),
            "marketing_names": copy.deepcopy(subj.marketing_names),
            "spec_claims": aggregated_specs,
            "published": subj.published,
        }

    def documents(self) -> dict[tuple[str, str], dict[str, Any]]:
        return {key: self.to_document(key[0], key[1]) for key in sorted(self._subjects)}


def load_document(document: dict[str, Any]) -> HardwareGenerationCatalogStore:
    """Validate and load a single hardware-generations document into a store."""
    problems = validate_document(document)
    if problems:
        raise HardwareGenerationError("; ".join(problems))
    store = HardwareGenerationCatalogStore()
    vendor_id = document["vendor_id"]
    subject_id = document["subject_id"]
    resolved = document["resolved_generation"]
    for claim in document["technical_claims"]:
        gen_id = claim["generation_id"]
        label = (
            resolved["canonical_label"]
            if resolved and resolved["generation_id"] == gen_id
            else claim["generation_code"]
        )
        scope_key = (claim["vendor_id"], claim["vocabulary"], claim["generation_code"])
        if gen_id not in store.definitions:
            store.definitions[gen_id] = {
                "generation_id": gen_id,
                "vendor_id": claim["vendor_id"],
                "vocabulary": claim["vocabulary"],
                "generation_code": claim["generation_code"],
                "canonical_label": label,
                "source_id": claim["source_id"],
                "source_date": claim["source_date"],
                "launch_date": claim["launch_date"],
                "verification_state": claim["verification_state"],
                "license_state": claim["license_state"],
                "source_approval_state": claim["source_approval_state"],
                "evidence": [dict(e) for e in claim["evidence"]],
                "spec_claims": [dict(s) for s in claim["spec_claims"]],
            }
            store._definition_index[scope_key] = gen_id

    store._subjects[(vendor_id, subject_id)] = _SubjectState(
        vendor_id=vendor_id,
        subject_type=document["subject_type"],
        subject_id=subject_id,
        product_family_id=document["product_family_id"],
        launch_date=document["launch_date"],
        technical_claims=copy.deepcopy(document["technical_claims"]),
        marketing_names=copy.deepcopy(document["marketing_names"]),
        published=document["published"],
    )
    return store
