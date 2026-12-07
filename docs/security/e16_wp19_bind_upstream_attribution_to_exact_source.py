"""Upstream attribution binding, lineage validation, and drift detection (#1221).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP19 (#1205) & UAD-E16-WP19-T01 (#1221): Record component name,
    immutable source revision, authorship, license text reference, retained
    copyright text, and local modifications inside software_catalog.
  - UAD-E16-WP19-T01-ST01 (#1251): Map every vendored fixture or derivative
    to one primary immutable origin or documented multi-origin lineage.
  - UAD-E16-WP19-T01-ST02 (#1252): Require attribution updates when tracked
    source pins or copied paths change, and invalidate evidence on digest
    drift until reviewed.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from enum import Enum
import hashlib
import re
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = "1.0.0"
EXPECTED_COLLECTION = "software_catalog"
EXPECTED_EXECUTION_MODE = "passive_metadata_only"

HEX_40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

FORBIDDEN_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "device_id",
        "device_uuid",
        "installation_id",
        "installed_at",
        "serial_number",
        "unit_serial",
        "cpid",
        "host_cpid",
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
        "token",
        "raw_payload",
    }
)


class AttributionErrorCode(str, Enum):
    MISSING_REQUIRED_FIELD = "missing_required_field"
    NON_IMMUTABLE_SOURCE_REVISION = "non_immutable_source_revision"
    MISSING_COPYRIGHT_RETENTION = "missing_copyright_retention"
    MISSING_LICENSE_TEXT_REFERENCE = "missing_license_text_reference"
    INCOMPLETE_MULTI_ORIGIN_LINEAGE = "incomplete_multi_origin_lineage"
    VERBATIM_MODIFICATION_MISMATCH = "verbatim_modification_mismatch"
    MISSING_MODIFICATION_DETAILS = "missing_modification_details"
    DIGEST_DRIFT_DETECTED = "digest_drift_detected"
    SOURCE_PIN_DRIFT_DETECTED = "source_pin_drift_detected"
    COPIED_PATH_DRIFT_DETECTED = "copied_path_drift_detected"
    UNVERIFIED_FIELDS_CLAIM_CONFLICT = "unverified_fields_claim_conflict"
    COLLECTION_BOUNDARY_VIOLATION = "collection_boundary_violation"
    COMPUTE_OPT_IN_REQUIRED = "compute_opt_in_required"
    INVALID_COPIED_PATH = "invalid_copied_path"


class AttributionError(Exception):
    """Fail-closed attribution contract violation with sanitized details."""

    def __init__(self, code: AttributionErrorCode, message: str) -> None:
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
class AttributionFinding:
    code: str
    field: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "field": self.field,
            "message": self.message,
        }


@dataclass(frozen=True)
class AttributionCheckResult:
    component_id: str
    passed: bool
    evidence_valid: bool
    verification_status: str
    computed_vendored_digest: str
    recorded_vendored_digest: str
    findings: tuple[dict[str, str], ...]
    unverified_fields: tuple[str, ...]
    requires_review: bool


def is_sha256_digest(value: Any) -> bool:
    """Return True if value matches canonical sha256:<64-lowercase-hex>."""
    return isinstance(value, str) and bool(SHA256_DIGEST_RE.fullmatch(value.strip()))


def is_immutable_revision(revision: Any) -> bool:
    """Return True only for immutable commit SHAs or cryptographic digests."""
    if not isinstance(revision, str):
        return False
    cleaned = revision.strip()
    return bool(
        HEX_40_RE.fullmatch(cleaned)
        or HEX_64_RE.fullmatch(cleaned)
        or SHA256_DIGEST_RE.fullmatch(cleaned)
    )


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalize_relative_posix_path(path: Any) -> str | None:
    if not isinstance(path, str):
        return None
    cleaned = path.strip()
    if not cleaned or cleaned.startswith("/") or "\\" in cleaned:
        return None
    parts = cleaned.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return "/".join(parts)


def compute_vendored_digest(files: Mapping[str, str]) -> str:
    """Compute deterministic canonical SHA-256 digest over sorted (path, text) pairs."""
    if not isinstance(files, Mapping) or not files:
        raise AttributionError(
            AttributionErrorCode.INVALID_COPIED_PATH,
            "vendored_files must be a non-empty mapping of relative path to text",
        )
    normalized_entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw_path, content in files.items():
        norm_path = _normalize_relative_posix_path(raw_path)
        if norm_path is None or norm_path in seen:
            raise AttributionError(
                AttributionErrorCode.INVALID_COPIED_PATH,
                f"invalid or duplicate copied path: {raw_path!r}",
            )
        if not isinstance(content, str):
            raise AttributionError(
                AttributionErrorCode.MISSING_REQUIRED_FIELD,
                f"vendored file content for {norm_path} must be text",
            )
        seen.add(norm_path)
        norm_text = content.replace("\r\n", "\n").replace("\r", "\n")
        normalized_entries.append((norm_path, norm_text))

    hasher = hashlib.sha256()
    for path, text in sorted(normalized_entries):
        hasher.update(path.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(text.encode("utf-8"))
        hasher.update(b"\x00")
    return f"sha256:{hasher.hexdigest()}"


def _find_forbidden_keys(payload: Any, prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            key_str = str(key)
            path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in FORBIDDEN_METADATA_KEYS:
                hits.append(path)
            hits.extend(_find_forbidden_keys(value, path))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            hits.extend(_find_forbidden_keys(item, f"{prefix}[{idx}]"))
    return hits


def _validate_copied_paths(
    copied_paths: Any,
    findings: list[AttributionFinding],
) -> list[str]:
    if not isinstance(copied_paths, list) or not copied_paths:
        findings.append(
            AttributionFinding(
                AttributionErrorCode.INVALID_COPIED_PATH.value,
                "copied_paths",
                "copied_paths must be a non-empty list of relative POSIX paths",
            )
        )
        return []
    normalized: list[str] = []
    seen: set[str] = set()
    for idx, raw_path in enumerate(copied_paths):
        norm = _normalize_relative_posix_path(raw_path)
        if norm is None or norm in seen:
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.INVALID_COPIED_PATH.value,
                    f"copied_paths[{idx}]",
                    f"invalid or duplicate copied path {raw_path!r}",
                )
            )
            continue
        seen.add(norm)
        normalized.append(norm)
    return sorted(normalized)


def _validate_origin(
    origin: Any,
    idx: int,
    findings: list[AttributionFinding],
) -> None:
    field_prefix = f"origins[{idx}]"
    if not isinstance(origin, Mapping):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                field_prefix,
                "origin entry must be an object",
            )
        )
        return

    for key in ("origin_id", "upstream_repo_url", "upstream_path", "authorship"):
        if not _is_non_empty_str(origin.get(key)):
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                    f"{field_prefix}.{key}",
                    f"origin.{key} is required",
                )
            )

    if origin.get("origin_role") not in ("primary", "contributing"):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.INCOMPLETE_MULTI_ORIGIN_LINEAGE.value,
                f"{field_prefix}.origin_role",
                "origin_role must be 'primary' or 'contributing'",
            )
        )

    if not is_immutable_revision(origin.get("source_revision")):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.NON_IMMUTABLE_SOURCE_REVISION.value,
                f"{field_prefix}.source_revision",
                "source_revision must be an immutable 40-hex commit SHA or sha256 digest",
            )
        )

    if not _is_non_empty_str(origin.get("retained_copyright_text")):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_COPYRIGHT_RETENTION.value,
                f"{field_prefix}.retained_copyright_text",
                "retained_copyright_text is required",
            )
        )

    if (
        not _is_non_empty_str(origin.get("license_spdx"))
        or not _is_non_empty_str(origin.get("license_text_ref"))
        or not is_sha256_digest(origin.get("license_text_digest"))
    ):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_LICENSE_TEXT_REFERENCE.value,
                f"{field_prefix}.license_text_ref",
                "license_spdx, license_text_ref, and sha256 license_text_digest are required",
            )
        )

    if not is_sha256_digest(origin.get("upstream_source_digest")):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                f"{field_prefix}.upstream_source_digest",
                "upstream_source_digest must be a canonical sha256:<64-hex> digest",
            )
        )


def _validate_lineage_and_modifications(
    record: Mapping[str, Any],
    origins: list[Any],
    findings: list[AttributionFinding],
) -> None:
    lineage_kind = record.get("lineage_kind")
    if lineage_kind not in ("single_origin", "multi_origin"):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                "lineage_kind",
                "lineage_kind must be 'single_origin' or 'multi_origin'",
            )
        )
    elif lineage_kind == "single_origin":
        if len(origins) != 1 or origins[0].get("origin_role") != "primary":
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.INCOMPLETE_MULTI_ORIGIN_LINEAGE.value,
                    "origins",
                    "single_origin must define exactly one origin with origin_role='primary'",
                )
            )
    else:
        origin_ids = [o.get("origin_id") for o in origins if isinstance(o, Mapping)]
        roles = [o.get("origin_role") for o in origins if isinstance(o, Mapping)]
        if len(origins) < 2 or "primary" not in roles or len(set(origin_ids)) != len(origins):
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.INCOMPLETE_MULTI_ORIGIN_LINEAGE.value,
                    "origins",
                    "multi_origin requires >= 2 distinct origins including a primary origin",
                )
            )

    mod_status = record.get("modification_status")
    changed_files = record.get("changed_files")
    local_mods = record.get("local_modifications")
    recorded_digest = record.get("recorded_vendored_digest")

    if mod_status not in ("verbatim", "modified_derivative", "multi_origin_derivative"):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                "modification_status",
                "modification_status must be verbatim, modified_derivative, or multi_origin_derivative",
            )
        )
        return

    if mod_status == "verbatim":
        if lineage_kind != "single_origin":
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.VERBATIM_MODIFICATION_MISMATCH.value,
                    "lineage_kind",
                    "verbatim component must use single_origin lineage",
                )
            )
        if changed_files != [] or local_mods != "none":
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.VERBATIM_MODIFICATION_MISMATCH.value,
                    "changed_files",
                    "verbatim entry must have empty changed_files and local_modifications='none'",
                )
            )
        if (
            len(origins) == 1
            and isinstance(origins[0], Mapping)
            and is_sha256_digest(recorded_digest)
            and recorded_digest != origins[0].get("upstream_source_digest")
        ):
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.VERBATIM_MODIFICATION_MISMATCH.value,
                    "recorded_vendored_digest",
                    "verbatim recorded_vendored_digest must equal upstream_source_digest",
                )
            )
        return

    if mod_status == "multi_origin_derivative" and lineage_kind != "multi_origin":
        findings.append(
            AttributionFinding(
                AttributionErrorCode.INCOMPLETE_MULTI_ORIGIN_LINEAGE.value,
                "lineage_kind",
                "multi_origin_derivative requires lineage_kind='multi_origin'",
            )
        )

    if not _is_non_empty_str(local_mods) or local_mods == "none":
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_MODIFICATION_DETAILS.value,
                "local_modifications",
                "derivative entries must document local_modifications",
            )
        )
    if not isinstance(changed_files, list) or not changed_files:
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_MODIFICATION_DETAILS.value,
                "changed_files",
                "derivative entries must list at least one entry in changed_files",
            )
        )
        return

    for idx, entry in enumerate(changed_files):
        if not isinstance(entry, Mapping):
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.MISSING_MODIFICATION_DETAILS.value,
                    f"changed_files[{idx}]",
                    "changed_files entry must be an object",
                )
            )
            continue
        if _normalize_relative_posix_path(entry.get("path")) is None:
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.INVALID_COPIED_PATH.value,
                    f"changed_files[{idx}].path",
                    "changed_files path must be a valid relative POSIX path",
                )
            )
        if not _is_non_empty_str(entry.get("change_summary")) or not is_sha256_digest(
            entry.get("diff_digest")
        ):
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.MISSING_MODIFICATION_DETAILS.value,
                    f"changed_files[{idx}]",
                    "changed_files entry requires change_summary and canonical sha256 diff_digest",
                )
            )
        if not _is_non_empty_str(entry.get("retained_copyright_text")):
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.MISSING_COPYRIGHT_RETENTION.value,
                    f"changed_files[{idx}].retained_copyright_text",
                    "changed_files entry must retain upstream copyright text",
                )
            )


def _validate_verification_and_review(
    record: Mapping[str, Any],
    findings: list[AttributionFinding],
) -> None:
    status = record.get("verification_status")
    unverified_fields = record.get("unverified_fields")
    review = record.get("review_record")
    recorded_digest = record.get("recorded_vendored_digest")

    if status not in ("verified", "unverified", "invalidated_pending_review"):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                "verification_status",
                "verification_status must be verified, unverified, or invalidated_pending_review",
            )
        )
        return

    if not isinstance(unverified_fields, list) or not all(
        _is_non_empty_str(f) for f in unverified_fields
    ):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                "unverified_fields",
                "unverified_fields must be a list of field names",
            )
        )
        return

    if status == "verified":
        if unverified_fields:
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.UNVERIFIED_FIELDS_CLAIM_CONFLICT.value,
                    "unverified_fields",
                    "verified status is invalid while unverified_fields is non-empty",
                )
            )
        if (
            not isinstance(review, Mapping)
            or not _is_non_empty_str(review.get("reviewer"))
            or not _is_non_empty_str(review.get("reviewed_at"))
            or review.get("review_decision") != "approved"
            or review.get("reviewed_digest") != recorded_digest
        ):
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.UNVERIFIED_FIELDS_CLAIM_CONFLICT.value,
                    "review_record",
                    "verified status requires an approved review_record matching recorded_vendored_digest",
                )
            )


def validate_attribution_record(record: Mapping[str, Any]) -> list[dict[str, str]]:
    """Validate an attribution record and return structured findings (empty if valid)."""
    if not isinstance(record, Mapping):
        return [
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                "record",
                "attribution record must be a mapping",
            ).to_dict()
        ]

    findings: list[AttributionFinding] = []

    forbidden_hits = _find_forbidden_keys(record)
    if forbidden_hits or record.get("source_collection") != EXPECTED_COLLECTION:
        findings.append(
            AttributionFinding(
                AttributionErrorCode.COLLECTION_BOUNDARY_VIOLATION.value,
                "source_collection",
                "attribution records must stay in software_catalog without user_data or secret keys",
            )
        )

    if record.get("execution_mode") != EXPECTED_EXECUTION_MODE:
        findings.append(
            AttributionFinding(
                AttributionErrorCode.COMPUTE_OPT_IN_REQUIRED.value,
                "execution_mode",
                "attribution inspection requires execution_mode='passive_metadata_only'",
            )
        )

    for key in ("component_id", "component_name"):
        if not _is_non_empty_str(record.get(key)):
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                    key,
                    f"{key} is required",
                )
            )

    if not is_sha256_digest(record.get("recorded_vendored_digest")):
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                "recorded_vendored_digest",
                "recorded_vendored_digest must be a canonical sha256:<64-hex> digest",
            )
        )

    _validate_copied_paths(record.get("copied_paths"), findings)

    origins = record.get("origins")
    if not isinstance(origins, list) or not origins:
        findings.append(
            AttributionFinding(
                AttributionErrorCode.MISSING_REQUIRED_FIELD.value,
                "origins",
                "origins must be a non-empty list",
            )
        )
        origins_list: list[Any] = []
    else:
        origins_list = origins
        for idx, origin in enumerate(origins_list):
            _validate_origin(origin, idx, findings)

    _validate_lineage_and_modifications(record, origins_list, findings)
    _validate_verification_and_review(record, findings)

    return [item.to_dict() for item in findings]


def require_valid_attribution_record(record: Mapping[str, Any]) -> None:
    """Validate record fail-closed, raising AttributionError on the first finding."""
    findings = validate_attribution_record(record)
    if findings:
        first = findings[0]
        raise AttributionError(AttributionErrorCode(first["code"]), first["message"])


def check_attribution_and_drift(
    record: Mapping[str, Any],
    vendored_files: Mapping[str, str],
    *,
    tracked_source_pins: Mapping[str, str] | None = None,
    tracked_copied_paths: Sequence[str] | None = None,
) -> AttributionCheckResult:
    """Validate attribution record, compare vendored digest, and detect pin/path drift."""
    raw_findings = validate_attribution_record(record)
    findings: list[dict[str, str]] = list(raw_findings)

    component_id = str(record.get("component_id") or "")
    recorded_digest = str(record.get("recorded_vendored_digest") or "")
    declared_status = str(record.get("verification_status") or "unverified")
    raw_unverified = record.get("unverified_fields")
    unverified_fields = (
        tuple(str(item) for item in raw_unverified)
        if isinstance(raw_unverified, list)
        else ()
    )

    try:
        computed_digest = compute_vendored_digest(vendored_files)
    except AttributionError as exc:
        computed_digest = ""
        findings.append(
            AttributionFinding(exc.code.value, "vendored_files", exc.message).to_dict()
        )

    expected_paths = sorted(
        p
        for p in (
            _normalize_relative_posix_path(raw)
            for raw in (record.get("copied_paths") or [])
        )
        if p is not None
    )
    actual_file_paths = sorted(
        p
        for p in (_normalize_relative_posix_path(raw) for raw in vendored_files.keys())
        if p is not None
    )
    if actual_file_paths and expected_paths and actual_file_paths != expected_paths:
        findings.append(
            AttributionFinding(
                AttributionErrorCode.COPIED_PATH_DRIFT_DETECTED.value,
                "copied_paths",
                "vendored file paths diverge from attribution copied_paths",
            ).to_dict()
        )

    if tracked_copied_paths is not None:
        tracked_norm: list[str] = []
        invalid_tracked = False
        for raw in tracked_copied_paths:
            norm = _normalize_relative_posix_path(raw)
            if norm is None:
                invalid_tracked = True
            else:
                tracked_norm.append(norm)
        if invalid_tracked:
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.INVALID_COPIED_PATH.value,
                    "tracked_copied_paths",
                    "tracked_copied_paths contains an invalid path",
                ).to_dict()
            )
        elif sorted(set(tracked_norm)) != expected_paths:
            findings.append(
                AttributionFinding(
                    AttributionErrorCode.COPIED_PATH_DRIFT_DETECTED.value,
                    "copied_paths",
                    "tracked copied paths changed without updating attribution record",
                ).to_dict()
            )

    if tracked_source_pins is not None and isinstance(record.get("origins"), list):
        recorded_pins = {
            str(origin.get("origin_id")): str(origin.get("source_revision"))
            for origin in record["origins"]
            if isinstance(origin, Mapping) and origin.get("origin_id")
        }
        for origin_id, tracked_pin in tracked_source_pins.items():
            if origin_id not in recorded_pins or recorded_pins[origin_id] != tracked_pin:
                findings.append(
                    AttributionFinding(
                        AttributionErrorCode.SOURCE_PIN_DRIFT_DETECTED.value,
                        f"origins.{origin_id}.source_revision",
                        f"tracked source pin for {origin_id} changed without updating attribution",
                    ).to_dict()
                )

    drift_codes = {
        AttributionErrorCode.DIGEST_DRIFT_DETECTED.value,
        AttributionErrorCode.SOURCE_PIN_DRIFT_DETECTED.value,
        AttributionErrorCode.COPIED_PATH_DRIFT_DETECTED.value,
    }
    if computed_digest and recorded_digest and computed_digest != recorded_digest:
        findings.append(
            AttributionFinding(
                AttributionErrorCode.DIGEST_DRIFT_DETECTED.value,
                "recorded_vendored_digest",
                "computed vendored digest differs from recorded_vendored_digest",
            ).to_dict()
        )

    has_drift = any(item["code"] in drift_codes for item in findings)
    if has_drift:
        effective_status = "invalidated_pending_review"
    else:
        effective_status = declared_status

    evidence_valid = (
        not findings
        and effective_status == "verified"
        and not unverified_fields
    )
    requires_review = not evidence_valid

    return AttributionCheckResult(
        component_id=component_id,
        passed=evidence_valid,
        evidence_valid=evidence_valid,
        verification_status=effective_status,
        computed_vendored_digest=computed_digest,
        recorded_vendored_digest=recorded_digest,
        findings=tuple(findings),
        unverified_fields=unverified_fields,
        requires_review=requires_review,
    )


def apply_review_update(
    record: Mapping[str, Any],
    vendored_files: Mapping[str, str],
    *,
    reviewer: str,
    reviewed_at: str,
    review_decision: str,
    updated_changed_files: list[dict[str, Any]] | None = None,
    updated_local_modifications: str | None = None,
    updated_modification_status: str | None = None,
    updated_origins: list[dict[str, Any]] | None = None,
    updated_copied_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Return a reviewed copy of record bound to current vendored_files digest."""
    updated = copy.deepcopy(dict(record))
    new_digest = compute_vendored_digest(vendored_files)
    updated["recorded_vendored_digest"] = new_digest
    if updated_copied_paths is not None:
        updated["copied_paths"] = sorted(updated_copied_paths)
    else:
        updated["copied_paths"] = sorted(vendored_files.keys())
    if updated_origins is not None:
        updated["origins"] = copy.deepcopy(updated_origins)
    if updated_changed_files is not None:
        updated["changed_files"] = copy.deepcopy(updated_changed_files)
    if updated_local_modifications is not None:
        updated["local_modifications"] = updated_local_modifications
    if updated_modification_status is not None:
        updated["modification_status"] = updated_modification_status

    updated["review_record"] = {
        "reviewer": reviewer,
        "reviewed_at": reviewed_at,
        "review_decision": review_decision,
        "reviewed_digest": new_digest,
    }
    if review_decision == "approved":
        updated["verification_status"] = "verified"
        updated["unverified_fields"] = []
    else:
        updated["verification_status"] = "unverified"
        updated["unverified_fields"] = ["review_record"]
    return updated


def audit_attribution_catalog(
    entries: Sequence[Mapping[str, Any]],
    vendored_files_by_component: Mapping[str, Mapping[str, str]],
    *,
    tracked_pins_by_component: Mapping[str, Mapping[str, str]] | None = None,
    tracked_paths_by_component: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    """Audit multiple attribution entries and summarize component-level results."""
    results: list[AttributionCheckResult] = []
    for entry in entries:
        comp_id = str(entry.get("component_id") or "")
        files = vendored_files_by_component.get(comp_id, {})
        pins = (
            tracked_pins_by_component.get(comp_id)
            if tracked_pins_by_component is not None
            else None
        )
        paths = (
            tracked_paths_by_component.get(comp_id)
            if tracked_paths_by_component is not None
            else None
        )
        results.append(
            check_attribution_and_drift(
                entry,
                files,
                tracked_source_pins=pins,
                tracked_copied_paths=paths,
            )
        )

    passed_count = sum(1 for r in results if r.passed)
    return {
        "total": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count,
        "all_passed": passed_count == len(results) and len(results) > 0,
        "results": results,
    }


def _parse_marked_markdown_table(markdown: str, marker_name: str) -> list[list[str]]:
    begin_marker = f"<!-- BEGIN {marker_name} -->"
    end_marker = f"<!-- END {marker_name} -->"
    start = markdown.find(begin_marker)
    end = markdown.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"Missing or malformed marker block: {marker_name}")
    block = markdown[start + len(begin_marker) : end]
    rows: list[list[str]] = []
    for line in block.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        protected = stripped.strip("|").replace("\\|", "\x00")
        cells = [
            cell.replace("\x00", "|").strip().replace("`", "")
            for cell in protected.split("|")
        ]
        rows.append(cells)
    if len(rows) < 3:
        raise ValueError(f"Expected markdown table with header and rows in {marker_name}")
    return rows[2:]  # skip header + separator


def parse_attribution_fields_from_doc(markdown: str) -> list[dict[str, str]]:
    """Parse <!-- BEGIN attribution-fields --> table rows from docs/security/attribution.md."""
    return [
        {
            "field": cells[0],
            "level": cells[1],
            "requirement": cells[2],
            "constraint": cells[3],
            "purpose": cells[4],
        }
        for cells in _parse_marked_markdown_table(markdown, "attribution-fields")
    ]


def parse_demo_catalog_from_doc(markdown: str) -> list[dict[str, Any]]:
    """Parse <!-- BEGIN demo-attribution-catalog --> table rows from docs/security/attribution.md."""
    return [
        {
            "component_id": cells[0],
            "component_name": cells[1],
            "lineage_kind": cells[2],
            "modification_status": cells[3],
            "origin_count": int(cells[4]),
            "changed_file_count": int(cells[5]),
            "verification_status": cells[6],
        }
        for cells in _parse_marked_markdown_table(markdown, "demo-attribution-catalog")
    ]


def parse_failure_codes_from_doc(markdown: str) -> list[dict[str, Any]]:
    """Parse <!-- BEGIN failure-codes --> table rows from docs/security/attribution.md."""
    return [
        {
            "reason_code": cells[0],
            "disposition": cells[1],
            "invalidates_evidence": cells[2].lower() == "true",
            "trigger_condition": cells[3],
        }
        for cells in _parse_marked_markdown_table(markdown, "failure-codes")
    ]
