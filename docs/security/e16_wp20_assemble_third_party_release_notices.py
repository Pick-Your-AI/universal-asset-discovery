"""Third-party release notice selection, assembly, and artifact verification (#1222).

Stdlib-only Python 3.12+ implementation covering:
  - UAD-E16-WP20 (#1206) & UAD-E16-WP20-T01 (#1222): Generate third-party
    release notices from authorized software_catalog inventory, cleared license
    records, and verified attribution records with exact applicable text,
    deduplicating each distributed (component_id, version) once per scoped
    release and blocking when required evidence is missing or unverified.
  - UAD-E16-WP20-T01-ST01 (#1253): Enforce deterministic notice selection rules
    so developer-only, build-only, and clean-room API-boundary packages are not
    included in runtime notice dependencies.
  - UAD-E16-WP20-T01-ST02 (#1254): Pack and safely unpack release artifacts,
    verify release layout and notice index without collapsing version-specific
    obligations, and bind notice checksums to the release evidence record.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from enum import Enum
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any, Mapping, Sequence
import zipfile


SCHEMA_VERSION = "1.0.0"
POLICY_VERSION = "e16-wp20-v1"
EXPECTED_COLLECTION = "software_catalog"
EXPECTED_EXECUTION_MODE = "passive_metadata_only"

SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX_40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)

ALLOWED_DISTRIBUTION_SCOPES: frozenset[str] = frozenset(
    {
        "bundled_runtime",
        "referenced_runtime",
        "api_boundary_only",
        "dev_only",
        "build_only",
        "compute_opt_in_optional",
        "first_party_original",
    }
)

INCLUDED_RUNTIME_SCOPES: frozenset[str] = frozenset(
    {"bundled_runtime", "referenced_runtime", "compute_opt_in_optional"}
)

UNSHIPPED_EXCLUDED_SCOPES: frozenset[str] = frozenset(
    {"dev_only", "build_only", "api_boundary_only", "first_party_original"}
)

ALLOWED_NOTICE_OBLIGATIONS: frozenset[str] = frozenset(
    {"required", "attribution_only", "none"}
)

NOTICE_BEARING_OBLIGATIONS: frozenset[str] = frozenset(
    {"required", "attribution_only"}
)

FORBIDDEN_COLLECTION_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "device_id",
        "device_uuid",
        "installation_id",
        "installed_at",
        "user_id",
        "subject_id",
        "serial_number",
        "unit_serial",
        "cpid",
        "host_cpid",
        "raw_value",
        "raw_payload",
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
    }
)


class NoticeErrorCode(str, Enum):
    """Fail-closed reason codes for notice selection, assembly, and verification."""

    INVALID_SCHEMA = "invalid_notice_schema"
    COLLECTION_BOUNDARY_VIOLATION = "collection_boundary_violation"
    COMPUTE_OPT_IN_REQUIRED = "compute_opt_in_required"
    INVALID_DISTRIBUTION_SCOPE = "invalid_distribution_scope"
    DEV_PACKAGE_LEAK = "dev_package_leak"
    MISSING_LICENSE_EVIDENCE = "missing_license_evidence"
    UNAPPROVED_OR_UNKNOWN_LICENSE = "unapproved_or_unknown_license"
    MISSING_ATTRIBUTION_EVIDENCE = "missing_attribution_evidence"
    UNVERIFIED_EVIDENCE_FIELDS = "unverified_evidence_fields"
    NON_IMMUTABLE_SOURCE_REVISION = "non_immutable_source_revision"
    MISSING_COPYRIGHT_TEXT = "missing_copyright_text"
    MISSING_LICENSE_TEXT_REFERENCE = "missing_license_text_reference"
    MISSING_NOTICE_TEXT = "missing_notice_text"
    NOTICE_DIGEST_MISMATCH = "notice_digest_mismatch"
    MISSING_SOURCE_LINEAGE = "missing_source_lineage"
    CONFLICTING_NOTICE_OBLIGATION = "conflicting_notice_obligation"
    UNSAFE_ARCHIVE_MEMBER = "unsafe_archive_member"
    ARCHIVE_LIMIT_EXCEEDED = "archive_limit_exceeded"
    MISSING_NOTICE_ATTACHMENT = "missing_notice_attachment"
    UNEXPECTED_NOTICE_ATTACHMENT = "unexpected_notice_attachment"
    BUNDLE_DIGEST_MISMATCH = "bundle_digest_mismatch"
    INDEX_DIGEST_MISMATCH = "index_digest_mismatch"
    ATTACHMENT_DIGEST_MISMATCH = "attachment_digest_mismatch"


class NoticeComplianceError(Exception):
    """Fail-closed exception raised for notice selection, evidence, or artifact errors."""

    def __init__(self, code: NoticeErrorCode, message: str) -> None:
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
class NoticeSelectionDecision:
    component_id: str
    version: str
    distribution_scope: str
    shipped_in_release: bool
    notice_obligation: str
    include_in_notices: bool
    exclusion_reason: str | None
    runtime_id: str


@dataclass(frozen=True)
class NoticeEntry:
    component_id: str
    version: str
    component_name: str
    distribution_scope: str
    license_spdx: str
    source_revision: str
    retained_copyright_text: str
    license_text_ref: str
    license_text_digest: str
    source_license_ref: str
    source_attribution_ref: str
    notice_attachment_path: str
    notice_text: str
    notice_text_digest: str
    shipped_in_runtimes: tuple[str, ...]
    shipped_artifact_paths: tuple[str, ...]
    unverified_fields: tuple[str, ...]

    def to_index_dict(self) -> dict[str, Any]:
        return {
            "component_id": self.component_id,
            "version": self.version,
            "component_name": self.component_name,
            "distribution_scope": self.distribution_scope,
            "license_spdx": self.license_spdx,
            "source_revision": self.source_revision,
            "retained_copyright_text": self.retained_copyright_text,
            "license_text_ref": self.license_text_ref,
            "license_text_digest": self.license_text_digest,
            "source_license_ref": self.source_license_ref,
            "source_attribution_ref": self.source_attribution_ref,
            "notice_attachment_path": self.notice_attachment_path,
            "notice_text_digest": self.notice_text_digest,
            "shipped_in_runtimes": list(self.shipped_in_runtimes),
            "shipped_artifact_paths": list(self.shipped_artifact_paths),
            "unverified_fields": list(self.unverified_fields),
        }


@dataclass(frozen=True)
class AssembledNoticeBundle:
    release_id: str
    release_version: str
    notice_bundle_text: str
    notice_bundle_sha256: str
    notice_index: dict[str, Any]
    notice_index_json: str
    notice_index_sha256: str
    attachments: dict[str, str]
    release_evidence: dict[str, Any]
    entries: tuple[NoticeEntry, ...]
    excluded_components: tuple[NoticeSelectionDecision, ...]


@dataclass(frozen=True)
class PackagedNoticeVerificationResult:
    passed: bool
    release_id: str
    verified_component_keys: tuple[str, ...]
    verified_attachments: tuple[str, ...]
    notice_bundle_sha256: str
    notice_index_sha256: str


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def normalize_notice_text(text: str) -> str:
    """Normalize line endings to LF and ensure deterministic trailing newline."""
    if not isinstance(text, str):
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_NOTICE_TEXT,
            "notice text must be a string",
        )
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    stripped = normalized.strip("\n")
    if not stripped.strip():
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_NOTICE_TEXT,
            "notice text must be non-empty",
        )
    return f"{stripped}\n"


def compute_text_sha256(text: str) -> str:
    """Compute canonical sha256:<64-hex> over UTF-8 normalized text."""
    return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"


def compute_bytes_sha256(data: bytes) -> str:
    """Compute canonical sha256:<64-hex> over raw bytes."""
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def canonical_json_dumps(payload: Any) -> str:
    """Deterministic ASCII-safe canonical JSON representation."""
    return json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


def is_sha256_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_DIGEST_RE.fullmatch(value.strip()))


def is_immutable_revision(revision: Any) -> bool:
    if not isinstance(revision, str):
        return False
    cleaned = revision.strip()
    return bool(
        HEX_40_RE.fullmatch(cleaned)
        or HEX_64_RE.fullmatch(cleaned)
        or SHA256_DIGEST_RE.fullmatch(cleaned)
    )


def _find_forbidden_keys(payload: Any, prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            key_str = str(key)
            path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in FORBIDDEN_COLLECTION_KEYS:
                hits.append(path)
            hits.extend(_find_forbidden_keys(value, path))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            hits.extend(_find_forbidden_keys(item, f"{prefix}[{idx}]"))
    return hits


def assert_collection_and_execution_boundary(
    payload: Any,
    *,
    expected_collection: str = EXPECTED_COLLECTION,
    expected_execution_mode: str = EXPECTED_EXECUTION_MODE,
) -> None:
    """Enforce three-collection isolation and passive metadata execution mode."""
    forbidden = _find_forbidden_keys(payload)
    if forbidden:
        raise NoticeComplianceError(
            NoticeErrorCode.COLLECTION_BOUNDARY_VIOLATION,
            f"forbidden user_data/hardware_catalog/secret fields present: {', '.join(forbidden)}",
        )
    if isinstance(payload, Mapping):
        source_collection = payload.get("source_collection")
        if source_collection is not None and source_collection != expected_collection:
            raise NoticeComplianceError(
                NoticeErrorCode.COLLECTION_BOUNDARY_VIOLATION,
                f"source_collection must be {expected_collection!r}, got {source_collection!r}",
            )
        execution_mode = payload.get("execution_mode")
        if execution_mode is not None and execution_mode != expected_execution_mode:
            raise NoticeComplianceError(
                NoticeErrorCode.COMPUTE_OPT_IN_REQUIRED,
                f"execution_mode must be {expected_execution_mode!r}, got {execution_mode!r}",
            )


def _component_key(component_id: str, version: str) -> str:
    return f"{component_id}@{version}"


def _attachment_path(component_id: str, version: str) -> str:
    """Return deterministic, collision-free per-component/per-version path."""
    for label, part in (("component_id", component_id), ("version", version)):
        if (
            not _is_non_empty_str(part)
            or "/" in part
            or "\\" in part
            or part in (".", "..")
            or ".." in part
        ):
            raise NoticeComplianceError(
                NoticeErrorCode.INVALID_SCHEMA,
                f"unsafe {label} for notice attachment path: {part!r}",
            )
    return f"notices/{component_id}/{version}/NOTICE.txt"


def evaluate_component_selection(
    component: Mapping[str, Any],
    *,
    compute_opt_in_enabled: bool = False,
) -> NoticeSelectionDecision:
    """Determine whether an inventory entry is distributed with a notice obligation."""
    assert_collection_and_execution_boundary(component)
    comp_id = component.get("component_id")
    version = component.get("version")
    scope = component.get("distribution_scope")
    obligation = component.get("notice_obligation")
    runtime_id = component.get("runtime_id") or "unspecified-runtime"
    shipped = component.get("shipped_in_release")
    force_include = bool(component.get("force_include_in_notices", False))

    if not _is_non_empty_str(comp_id) or not _is_non_empty_str(version):
        raise NoticeComplianceError(
            NoticeErrorCode.INVALID_SCHEMA,
            "component_id and version are required non-empty strings",
        )
    if scope not in ALLOWED_DISTRIBUTION_SCOPES:
        raise NoticeComplianceError(
            NoticeErrorCode.INVALID_DISTRIBUTION_SCOPE,
            f"unsupported distribution_scope {scope!r} for {_component_key(comp_id, version)}",
        )
    if obligation not in ALLOWED_NOTICE_OBLIGATIONS:
        raise NoticeComplianceError(
            NoticeErrorCode.INVALID_SCHEMA,
            f"unsupported notice_obligation {obligation!r} for {_component_key(comp_id, version)}",
        )
    if not isinstance(shipped, bool):
        raise NoticeComplianceError(
            NoticeErrorCode.INVALID_SCHEMA,
            f"shipped_in_release must be boolean for {_component_key(comp_id, version)}",
        )

    key = _component_key(comp_id, version)

    if scope in UNSHIPPED_EXCLUDED_SCOPES:
        if shipped or force_include:
            raise NoticeComplianceError(
                NoticeErrorCode.DEV_PACKAGE_LEAK,
                f"unshipped scope {scope!r} component {key} cannot be marked shipped or forced into runtime notices",
            )
        return NoticeSelectionDecision(
            component_id=comp_id,
            version=version,
            distribution_scope=scope,
            shipped_in_release=False,
            notice_obligation=obligation,
            include_in_notices=False,
            exclusion_reason=f"excluded_scope:{scope}",
            runtime_id=str(runtime_id),
        )

    if scope == "compute_opt_in_optional":
        if shipped and not compute_opt_in_enabled:
            raise NoticeComplianceError(
                NoticeErrorCode.COMPUTE_OPT_IN_REQUIRED,
                f"compute_opt_in_optional component {key} cannot be shipped without explicit compute opt-in",
            )
        if not shipped:
            return NoticeSelectionDecision(
                component_id=comp_id,
                version=version,
                distribution_scope=scope,
                shipped_in_release=False,
                notice_obligation=obligation,
                include_in_notices=False,
                exclusion_reason="excluded_optional_compute_not_shipped",
                runtime_id=str(runtime_id),
            )

    if not shipped:
        return NoticeSelectionDecision(
            component_id=comp_id,
            version=version,
            distribution_scope=scope,
            shipped_in_release=False,
            notice_obligation=obligation,
            include_in_notices=False,
            exclusion_reason="excluded_not_shipped",
            runtime_id=str(runtime_id),
        )

    if obligation not in NOTICE_BEARING_OBLIGATIONS:
        return NoticeSelectionDecision(
            component_id=comp_id,
            version=version,
            distribution_scope=scope,
            shipped_in_release=True,
            notice_obligation=obligation,
            include_in_notices=False,
            exclusion_reason="excluded_no_notice_obligation",
            runtime_id=str(runtime_id),
        )

    return NoticeSelectionDecision(
        component_id=comp_id,
        version=version,
        distribution_scope=scope,
        shipped_in_release=True,
        notice_obligation=obligation,
        include_in_notices=True,
        exclusion_reason=None,
        runtime_id=str(runtime_id),
    )


def compare_dev_and_runtime_manifests(
    dev_manifest: Sequence[Mapping[str, Any]],
    runtime_manifest: Sequence[Mapping[str, Any]],
    *,
    compute_opt_in_enabled: bool = False,
) -> dict[str, Any]:
    """Compare dev and runtime manifests and confirm dev-only packages stay excluded."""
    dev_decisions = [
        evaluate_component_selection(item, compute_opt_in_enabled=compute_opt_in_enabled)
        for item in dev_manifest
    ]
    runtime_decisions = [
        evaluate_component_selection(item, compute_opt_in_enabled=compute_opt_in_enabled)
        for item in runtime_manifest
    ]

    for dec in runtime_decisions:
        if dec.distribution_scope == "dev_only":
            raise NoticeComplianceError(
                NoticeErrorCode.DEV_PACKAGE_LEAK,
                f"developer-only package {_component_key(dec.component_id, dec.version)} appeared in runtime manifest",
            )

    dev_included_keys = sorted(
        {_component_key(d.component_id, d.version) for d in dev_decisions if d.include_in_notices}
    )
    runtime_included_keys = sorted(
        {_component_key(d.component_id, d.version) for d in runtime_decisions if d.include_in_notices}
    )
    dev_excluded_keys = sorted(
        {_component_key(d.component_id, d.version) for d in dev_decisions if not d.include_in_notices}
    )
    return {
        "dev_included_keys": dev_included_keys,
        "runtime_included_keys": runtime_included_keys,
        "dev_excluded_keys": dev_excluded_keys,
        "identical_notice_scope": dev_included_keys == runtime_included_keys,
    }


def _index_records_by_key(
    records: Sequence[Mapping[str, Any]],
    *,
    record_kind: str,
) -> dict[str, Mapping[str, Any]]:
    indexed: dict[str, Mapping[str, Any]] = {}
    for rec in records:
        assert_collection_and_execution_boundary(rec)
        comp_id = rec.get("component_id")
        version = rec.get("version")
        if not _is_non_empty_str(comp_id) or not _is_non_empty_str(version):
            raise NoticeComplianceError(
                NoticeErrorCode.INVALID_SCHEMA,
                f"{record_kind} record must include non-empty component_id and version",
            )
        key = _component_key(comp_id, version)
        if key in indexed:
            raise NoticeComplianceError(
                NoticeErrorCode.CONFLICTING_NOTICE_OBLIGATION,
                f"duplicate {record_kind} record for {key}",
            )
        indexed[key] = rec
    return indexed


def _validate_evidence_for_component(
    key: str,
    license_rec: Mapping[str, Any] | None,
    attribution_rec: Mapping[str, Any] | None,
    notice_text_entry: Any,
) -> tuple[str, str, str, str, str, str, str, str, str]:
    """Validate license, attribution, and notice text evidence fail closed."""
    if license_rec is None:
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_LICENSE_EVIDENCE,
            f"missing authorized license record for {key}",
        )
    if attribution_rec is None:
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_ATTRIBUTION_EVIDENCE,
            f"missing verified attribution record for {key}",
        )

    assert_collection_and_execution_boundary(license_rec)
    assert_collection_and_execution_boundary(attribution_rec)

    lic_unverified = license_rec.get("unverified_fields")
    attr_unverified = attribution_rec.get("unverified_fields")
    if not isinstance(lic_unverified, list) or not isinstance(attr_unverified, list):
        raise NoticeComplianceError(
            NoticeErrorCode.INVALID_SCHEMA,
            f"unverified_fields must be explicit lists for {key}",
        )
    if lic_unverified or attr_unverified:
        combined = sorted({str(f) for f in [*lic_unverified, *attr_unverified]})
        raise NoticeComplianceError(
            NoticeErrorCode.UNVERIFIED_EVIDENCE_FIELDS,
            f"unverified fields block notice clearance for {key}: {', '.join(combined)}",
        )

    concluded_status = license_rec.get("concluded_status")
    license_spdx = license_rec.get("license_spdx")
    approval_state = license_rec.get("approval_state")
    release_gate_status = license_rec.get("release_gate_status")
    license_text_present = license_rec.get("license_text_present")
    if (
        concluded_status in (None, "", "unknown")
        or not _is_non_empty_str(license_spdx)
        or license_spdx.strip().upper() in ("NOASSERTION", "NONE", "UNKNOWN")
        or approval_state != "cleared"
        or release_gate_status != "cleared"
        or license_text_present is not True
    ):
        raise NoticeComplianceError(
            NoticeErrorCode.UNAPPROVED_OR_UNKNOWN_LICENSE,
            f"license record for {key} is not cleared with known concluded SPDX expression",
        )

    attr_verif = attribution_rec.get("verification_status")
    if attr_verif != "verified":
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_ATTRIBUTION_EVIDENCE,
            f"attribution verification_status must be 'verified' for {key}, got {attr_verif!r}",
        )

    attr_spdx = attribution_rec.get("license_spdx")
    if attr_spdx != license_spdx:
        raise NoticeComplianceError(
            NoticeErrorCode.CONFLICTING_NOTICE_OBLIGATION,
            f"license_spdx mismatch between license ({license_spdx!r}) and attribution ({attr_spdx!r}) for {key}",
        )

    source_revision = attribution_rec.get("source_revision")
    if not is_immutable_revision(source_revision):
        raise NoticeComplianceError(
            NoticeErrorCode.NON_IMMUTABLE_SOURCE_REVISION,
            f"attribution source_revision must be an immutable commit SHA or digest for {key}",
        )

    copyright_text = attribution_rec.get("retained_copyright_text")
    if not _is_non_empty_str(copyright_text):
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_COPYRIGHT_TEXT,
            f"retained_copyright_text is required for {key}",
        )

    lic_ref = license_rec.get("license_text_ref")
    lic_digest = license_rec.get("license_text_digest")
    attr_ref = attribution_rec.get("license_text_ref")
    attr_digest = attribution_rec.get("license_text_digest")
    if (
        not _is_non_empty_str(lic_ref)
        or not _is_non_empty_str(attr_ref)
        or not is_sha256_digest(lic_digest)
        or not is_sha256_digest(attr_digest)
    ):
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_LICENSE_TEXT_REFERENCE,
            f"license_text_ref and valid license_text_digest are required for {key}",
        )
    if lic_ref != attr_ref or lic_digest != attr_digest:
        raise NoticeComplianceError(
            NoticeErrorCode.CONFLICTING_NOTICE_OBLIGATION,
            f"license_text_ref/digest conflict between license and attribution records for {key}",
        )

    source_license_ref = license_rec.get("source_license_ref")
    source_attribution_ref = attribution_rec.get("source_attribution_ref")
    if not _is_non_empty_str(source_license_ref) or not _is_non_empty_str(source_attribution_ref):
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_SOURCE_LINEAGE,
            f"source_license_ref and source_attribution_ref lineage are required for {key}",
        )

    if isinstance(notice_text_entry, Mapping):
        raw_notice_text = notice_text_entry.get("notice_text")
        expected_digest = notice_text_entry.get("expected_sha256") or notice_text_entry.get("notice_text_digest")
    elif isinstance(notice_text_entry, str):
        raw_notice_text = notice_text_entry
        expected_digest = None
    else:
        raw_notice_text = None
        expected_digest = None

    if not _is_non_empty_str(raw_notice_text):
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_NOTICE_TEXT,
            f"exact applicable notice_text is missing for {key}",
        )
    normalized_notice = normalize_notice_text(raw_notice_text)
    computed_notice_digest = compute_text_sha256(normalized_notice)
    if expected_digest is not None:
        if not is_sha256_digest(expected_digest) or expected_digest != computed_notice_digest:
            raise NoticeComplianceError(
                NoticeErrorCode.NOTICE_DIGEST_MISMATCH,
                f"notice text digest mismatch for {key}: expected {expected_digest!r}, got {computed_notice_digest!r}",
            )

    component_name = attribution_rec.get("component_name") or license_rec.get("component_name") or key
    return (
        str(component_name),
        str(license_spdx),
        str(source_revision),
        str(copyright_text).strip(),
        str(lic_ref).strip(),
        str(lic_digest),
        str(source_license_ref).strip(),
        str(source_attribution_ref).strip(),
        normalized_notice,
    )


def _render_notice_bundle(
    release_id: str,
    release_version: str,
    entries: Sequence[NoticeEntry],
) -> str:
    """Render deterministic human-readable NOTICE.txt with exact applicable text."""
    lines: list[str] = [
        "THIRD-PARTY SOFTWARE NOTICES AND INFORMATION",
        f"Release: {release_id} ({release_version})",
        f"Policy: {POLICY_VERSION}",
        "",
        "This release includes or references the following third-party software components.",
        "",
    ]
    for entry in entries:
        lines.extend(
            [
                "=" * 72,
                f"Component: {entry.component_name} ({entry.component_id} @ {entry.version})",
                f"Distribution Scope: {entry.distribution_scope}",
                f"License (SPDX): {entry.license_spdx}",
                f"Source Revision: {entry.source_revision}",
                f"Copyright: {entry.retained_copyright_text}",
                f"License Text Ref: {entry.license_text_ref} ({entry.license_text_digest})",
                f"Notice Attachment: {entry.notice_attachment_path} ({entry.notice_text_digest})",
                f"Shipped Runtimes: {', '.join(entry.shipped_in_runtimes)}",
                "-" * 72,
                entry.notice_text.rstrip("\n"),
                "",
            ]
        )
    return "\n".join(lines)


def assemble_release_notices(
    release_meta: Mapping[str, Any],
    manifest_components: Sequence[Mapping[str, Any]],
    license_records: Sequence[Mapping[str, Any]],
    attribution_records: Sequence[Mapping[str, Any]],
    notice_texts: Mapping[str, Any],
    *,
    compute_opt_in_enabled: bool = False,
) -> AssembledNoticeBundle:
    """Assemble deduplicated third-party release notices and bound evidence."""
    assert_collection_and_execution_boundary(release_meta)
    release_id = release_meta.get("release_id")
    release_version = release_meta.get("release_version")
    release_artifact_digest = release_meta.get("release_artifact_digest")
    if not _is_non_empty_str(release_id) or not _is_non_empty_str(release_version):
        raise NoticeComplianceError(
            NoticeErrorCode.INVALID_SCHEMA,
            "release_meta must specify non-empty release_id and release_version",
        )
    if not is_sha256_digest(release_artifact_digest):
        raise NoticeComplianceError(
            NoticeErrorCode.INVALID_SCHEMA,
            "release_meta.release_artifact_digest must be canonical sha256:<64-hex>",
        )

    licenses_by_key = _index_records_by_key(license_records, record_kind="license")
    attributions_by_key = _index_records_by_key(attribution_records, record_kind="attribution")

    grouped_included: dict[str, dict[str, Any]] = {}
    excluded: list[NoticeSelectionDecision] = []

    for raw_item in manifest_components:
        decision = evaluate_component_selection(
            raw_item,
            compute_opt_in_enabled=compute_opt_in_enabled,
        )
        if not decision.include_in_notices:
            excluded.append(decision)
            continue

        key = _component_key(decision.component_id, decision.version)
        shipped_path = str(raw_item.get("shipped_artifact_path") or "")
        bucket = grouped_included.get(key)
        if bucket is None:
            grouped_included[key] = {
                "component_id": decision.component_id,
                "version": decision.version,
                "distribution_scope": decision.distribution_scope,
                "runtimes": {decision.runtime_id},
                "artifact_paths": {shipped_path} if shipped_path else set(),
            }
        else:
            if bucket["distribution_scope"] != decision.distribution_scope:
                # Both bundled_runtime and referenced_runtime in same release keep bundled_runtime precedence
                if {bucket["distribution_scope"], decision.distribution_scope} == {
                    "bundled_runtime",
                    "referenced_runtime",
                }:
                    bucket["distribution_scope"] = "bundled_runtime"
                else:
                    raise NoticeComplianceError(
                        NoticeErrorCode.CONFLICTING_NOTICE_OBLIGATION,
                        f"conflicting distribution_scope for duplicate {key}",
                    )
            bucket["runtimes"].add(decision.runtime_id)
            if shipped_path:
                bucket["artifact_paths"].add(shipped_path)

    entries: list[NoticeEntry] = []
    attachments: dict[str, str] = {}
    for key in sorted(grouped_included.keys()):
        bucket = grouped_included[key]
        (
            component_name,
            license_spdx,
            source_revision,
            copyright_text,
            lic_ref,
            lic_digest,
            src_lic_ref,
            src_attr_ref,
            normalized_notice,
        ) = _validate_evidence_for_component(
            key,
            licenses_by_key.get(key),
            attributions_by_key.get(key),
            notice_texts.get(key),
        )
        att_path = _attachment_path(bucket["component_id"], bucket["version"])
        notice_digest = compute_text_sha256(normalized_notice)
        attachments[att_path] = normalized_notice
        entries.append(
            NoticeEntry(
                component_id=bucket["component_id"],
                version=bucket["version"],
                component_name=component_name,
                distribution_scope=bucket["distribution_scope"],
                license_spdx=license_spdx,
                source_revision=source_revision,
                retained_copyright_text=copyright_text,
                license_text_ref=lic_ref,
                license_text_digest=lic_digest,
                source_license_ref=src_lic_ref,
                source_attribution_ref=src_attr_ref,
                notice_attachment_path=att_path,
                notice_text=normalized_notice,
                notice_text_digest=notice_digest,
                shipped_in_runtimes=tuple(sorted(bucket["runtimes"])),
                shipped_artifact_paths=tuple(sorted(bucket["artifact_paths"])),
                unverified_fields=(),
            )
        )

    entries_sorted = tuple(
        sorted(entries, key=lambda e: (e.component_id.lower(), e.version))
    )
    bundle_text = _render_notice_bundle(release_id, release_version, entries_sorted)
    bundle_sha256 = compute_text_sha256(bundle_text)

    attachment_digests = {
        path: compute_text_sha256(text)
        for path, text in sorted(attachments.items())
    }
    notice_index = {
        "schema_version": SCHEMA_VERSION,
        "policy_version": POLICY_VERSION,
        "source_collection": EXPECTED_COLLECTION,
        "execution_mode": EXPECTED_EXECUTION_MODE,
        "release_id": release_id,
        "release_version": release_version,
        "release_artifact_digest": release_artifact_digest,
        "notice_bundle_path": "NOTICE.txt",
        "notice_bundle_sha256": bundle_sha256,
        "component_count": len(entries_sorted),
        "components": [entry.to_index_dict() for entry in entries_sorted],
        "excluded_dev_or_unshipped_keys": sorted(
            {_component_key(d.component_id, d.version) for d in excluded}
        ),
    }
    index_json = canonical_json_dumps(notice_index)
    index_sha256 = compute_text_sha256(index_json)

    release_evidence = {
        "schema_version": SCHEMA_VERSION,
        "policy_version": POLICY_VERSION,
        "source_collection": EXPECTED_COLLECTION,
        "execution_mode": EXPECTED_EXECUTION_MODE,
        "release_id": release_id,
        "release_version": release_version,
        "release_artifact_digest": release_artifact_digest,
        "notice_bundle_path": "NOTICE.txt",
        "notice_bundle_sha256": bundle_sha256,
        "notice_index_path": "notices/index.json",
        "notice_index_sha256": index_sha256,
        "included_component_keys": [
            _component_key(e.component_id, e.version) for e in entries_sorted
        ],
        "attachment_digests": attachment_digests,
    }

    return AssembledNoticeBundle(
        release_id=release_id,
        release_version=release_version,
        notice_bundle_text=bundle_text,
        notice_bundle_sha256=bundle_sha256,
        notice_index=notice_index,
        notice_index_json=index_json,
        notice_index_sha256=index_sha256,
        attachments=attachments,
        release_evidence=release_evidence,
        entries=entries_sorted,
        excluded_components=tuple(excluded),
    )


def pack_release_notice_artifact(
    bundle: AssembledNoticeBundle,
    archive_path: Path,
    *,
    fixed_date_time: tuple[int, int, int, int, int, int] = (2026, 12, 6, 0, 0, 0),
) -> bytes:
    """Write a deterministic zip archive containing the release notice layout."""
    files: dict[str, str] = {
        "NOTICE.txt": bundle.notice_bundle_text,
        "notices/index.json": bundle.notice_index_json,
        "release-evidence.json": canonical_json_dumps(bundle.release_evidence),
    }
    for rel_path, content in bundle.attachments.items():
        files[rel_path] = content

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path in sorted(files.keys()):
            zinfo = zipfile.ZipInfo(filename=rel_path, date_time=fixed_date_time)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = (0o644 & 0xFFFF) << 16
            zf.writestr(zinfo, files[rel_path].encode("utf-8"))
    raw_bytes = buf.getvalue()
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    archive_path.write_bytes(raw_bytes)
    return raw_bytes


def _validate_archive_member_path(raw_name: str) -> PurePosixPath:
    if not raw_name or raw_name.startswith("/") or "\\" in raw_name or "\x00" in raw_name:
        raise NoticeComplianceError(
            NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER,
            f"unsafe archive member path: {raw_name!r}",
        )
    cleaned = raw_name.rstrip("/")
    if not cleaned:
        raise NoticeComplianceError(
            NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER,
            f"empty archive member path: {raw_name!r}",
        )
    parts = cleaned.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise NoticeComplianceError(
            NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER,
            f"path traversal or dot segment in archive member: {raw_name!r}",
        )
    return PurePosixPath(*parts)


def safe_unpack_release_archive(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_files: int = 256,
    max_total_bytes: int = 5_000_000,
) -> list[str]:
    """Safely unpack a release zip artifact after rejecting traversal, symlinks, and bombs."""
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    seen_paths: set[str] = set()
    total_bytes = 0

    with zipfile.ZipFile(archive_path, mode="r") as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise NoticeComplianceError(
                NoticeErrorCode.ARCHIVE_LIMIT_EXCEEDED,
                f"archive contains {len(infos)} entries, exceeding max_files={max_files}",
            )
        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            if stat.S_ISLNK(mode):
                raise NoticeComplianceError(
                    NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER,
                    f"symlink archive member rejected: {info.filename!r}",
                )
            rel_posix = _validate_archive_member_path(info.filename)
            if info.is_dir():
                target_dir = (dest_root / rel_posix.as_posix()).resolve()
                if not target_dir.is_relative_to(dest_root):
                    raise NoticeComplianceError(
                        NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER,
                        f"directory escapes extraction root: {info.filename!r}",
                    )
                target_dir.mkdir(parents=True, exist_ok=True)
                continue

            rel_str = rel_posix.as_posix()
            if rel_str in seen_paths:
                raise NoticeComplianceError(
                    NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER,
                    f"duplicate archive member rejected: {rel_str!r}",
                )
            seen_paths.add(rel_str)

            if info.file_size > max_total_bytes:
                raise NoticeComplianceError(
                    NoticeErrorCode.ARCHIVE_LIMIT_EXCEEDED,
                    f"archive member {rel_str} exceeds max_total_bytes={max_total_bytes}",
                )

            data = zf.read(info)
            total_bytes += len(data)
            if total_bytes > max_total_bytes:
                raise NoticeComplianceError(
                    NoticeErrorCode.ARCHIVE_LIMIT_EXCEEDED,
                    f"archive uncompressed bytes exceed max_total_bytes={max_total_bytes}",
                )

            target_file = (dest_root / rel_str).resolve()
            if not target_file.is_relative_to(dest_root):
                raise NoticeComplianceError(
                    NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER,
                    f"file escapes extraction root: {info.filename!r}",
                )
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_bytes(data)
            extracted.append(rel_str)

    return sorted(extracted)


def verify_unpacked_release_notices(
    unpacked_dir: Path,
    expected_release_evidence: Mapping[str, Any],
    *,
    expected_notice_texts: Mapping[str, str] | None = None,
    forbidden_dev_keys: Sequence[str] = (),
) -> PackagedNoticeVerificationResult:
    """Verify unpacked release layout, notice index, attachments, and checksums."""
    assert_collection_and_execution_boundary(expected_release_evidence)
    bundle_path = unpacked_dir / "NOTICE.txt"
    index_path = unpacked_dir / "notices" / "index.json"
    evidence_path = unpacked_dir / "release-evidence.json"

    if not bundle_path.is_file():
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_NOTICE_ATTACHMENT,
            "unpacked release missing NOTICE.txt",
        )
    if not index_path.is_file():
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_NOTICE_ATTACHMENT,
            "unpacked release missing notices/index.json",
        )
    if not evidence_path.is_file():
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_NOTICE_ATTACHMENT,
            "unpacked release missing release-evidence.json",
        )

    bundle_bytes = bundle_path.read_bytes()
    actual_bundle_sha = compute_bytes_sha256(bundle_bytes)
    expected_bundle_sha = expected_release_evidence.get("notice_bundle_sha256")
    if actual_bundle_sha != expected_bundle_sha:
        raise NoticeComplianceError(
            NoticeErrorCode.BUNDLE_DIGEST_MISMATCH,
            f"NOTICE.txt digest mismatch: expected {expected_bundle_sha!r}, got {actual_bundle_sha!r}",
        )

    index_bytes = index_path.read_bytes()
    actual_index_sha = compute_bytes_sha256(index_bytes)
    expected_index_sha = expected_release_evidence.get("notice_index_sha256")
    if actual_index_sha != expected_index_sha:
        raise NoticeComplianceError(
            NoticeErrorCode.INDEX_DIGEST_MISMATCH,
            f"notices/index.json digest mismatch: expected {expected_index_sha!r}, got {actual_index_sha!r}",
        )

    index_doc = json.loads(index_bytes.decode("utf-8"))
    evidence_doc = json.loads(evidence_path.read_bytes().decode("utf-8"))
    assert_collection_and_execution_boundary(index_doc)
    assert_collection_and_execution_boundary(evidence_doc)

    if evidence_doc != dict(expected_release_evidence):
        raise NoticeComplianceError(
            NoticeErrorCode.INDEX_DIGEST_MISMATCH,
            "unpacked release-evidence.json does not match expected release evidence record",
        )
    if index_doc.get("notice_bundle_sha256") != actual_bundle_sha:
        raise NoticeComplianceError(
            NoticeErrorCode.BUNDLE_DIGEST_MISMATCH,
            "notices/index.json notice_bundle_sha256 disagrees with NOTICE.txt",
        )

    components = index_doc.get("components")
    if not isinstance(components, list):
        raise NoticeComplianceError(
            NoticeErrorCode.INVALID_SCHEMA,
            "notices/index.json components must be a list",
        )

    seen_keys: list[str] = []
    seen_set: set[str] = set()
    forbidden_set = set(forbidden_dev_keys)
    expected_attachments = dict(expected_release_evidence.get("attachment_digests") or {})
    verified_attachments: list[str] = []
    bundle_text = bundle_bytes.decode("utf-8")

    for row in components:
        assert_collection_and_execution_boundary(row)
        comp_id = str(row.get("component_id") or "")
        version = str(row.get("version") or "")
        scope = str(row.get("distribution_scope") or "")
        key = _component_key(comp_id, version)

        if scope in UNSHIPPED_EXCLUDED_SCOPES or key in forbidden_set:
            raise NoticeComplianceError(
                NoticeErrorCode.DEV_PACKAGE_LEAK,
                f"unshipped or developer-only package {key} leaked into notices/index.json",
            )
        if key in seen_set:
            raise NoticeComplianceError(
                NoticeErrorCode.CONFLICTING_NOTICE_OBLIGATION,
                f"duplicate component entry in notices/index.json: {key}",
            )
        seen_set.add(key)
        seen_keys.append(key)

        att_rel = str(row.get("notice_attachment_path") or "")
        if att_rel not in expected_attachments:
            raise NoticeComplianceError(
                NoticeErrorCode.UNEXPECTED_NOTICE_ATTACHMENT,
                f"attachment {att_rel!r} in index is not bound in release_evidence",
            )
        att_file = unpacked_dir / att_rel
        if not att_file.is_file():
            raise NoticeComplianceError(
                NoticeErrorCode.MISSING_NOTICE_ATTACHMENT,
                f"missing unpacked notice attachment {att_rel}",
            )
        att_bytes = att_file.read_bytes()
        att_sha = compute_bytes_sha256(att_bytes)
        if att_sha != row.get("notice_text_digest") or att_sha != expected_attachments[att_rel]:
            raise NoticeComplianceError(
                NoticeErrorCode.ATTACHMENT_DIGEST_MISMATCH,
                f"digest mismatch for {att_rel}: unpacked {att_sha!r}",
            )
        att_text = att_bytes.decode("utf-8")
        if expected_notice_texts is not None and key in expected_notice_texts:
            expected_norm = normalize_notice_text(expected_notice_texts[key])
            if att_text != expected_norm:
                raise NoticeComplianceError(
                    NoticeErrorCode.ATTACHMENT_DIGEST_MISMATCH,
                    f"unpacked notice text mismatch for {key}",
                )
        if att_text.strip() not in bundle_text:
            raise NoticeComplianceError(
                NoticeErrorCode.BUNDLE_DIGEST_MISMATCH,
                f"NOTICE.txt missing exact text for {key}",
            )
        verified_attachments.append(att_rel)

    expected_keys = list(expected_release_evidence.get("included_component_keys") or [])
    missing_keys = sorted(set(expected_keys) - seen_set)
    if missing_keys:
        raise NoticeComplianceError(
            NoticeErrorCode.MISSING_NOTICE_ATTACHMENT,
            f"expected distributed component notices missing or collapsed: {', '.join(missing_keys)}",
        )

    # Ensure no unindexed extra attachment files exist under notices/
    notices_dir = unpacked_dir / "notices"
    disk_attachments = sorted(
        p.relative_to(unpacked_dir).as_posix()
        for p in notices_dir.rglob("*")
        if p.is_file() and p.relative_to(unpacked_dir).as_posix() != "notices/index.json"
    )
    unexpected_files = sorted(set(disk_attachments) - set(verified_attachments))
    if unexpected_files:
        raise NoticeComplianceError(
            NoticeErrorCode.UNEXPECTED_NOTICE_ATTACHMENT,
            f"unexpected attachment files in unpacked notices/: {', '.join(unexpected_files)}",
        )

    for dev_key in forbidden_set:
        if dev_key in bundle_text:
            raise NoticeComplianceError(
                NoticeErrorCode.DEV_PACKAGE_LEAK,
                f"developer-only package {dev_key} found in NOTICE.txt",
            )

    return PackagedNoticeVerificationResult(
        passed=True,
        release_id=str(expected_release_evidence["release_id"]),
        verified_component_keys=tuple(sorted(seen_keys)),
        verified_attachments=tuple(sorted(verified_attachments)),
        notice_bundle_sha256=actual_bundle_sha,
        notice_index_sha256=actual_index_sha,
    )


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
    return rows[2:]


def parse_notice_selection_rules_from_doc(markdown: str) -> list[dict[str, Any]]:
    """Parse <!-- BEGIN notice-selection-rules --> table from docs/security/notices.md."""
    return [
        {
            "distribution_scope": cells[0],
            "shipped_in_release": cells[1].lower() == "true",
            "notice_obligation": cells[2],
            "included_in_runtime_notices": cells[3].lower() == "true",
            "rule_rationale": cells[4],
        }
        for cells in _parse_marked_markdown_table(markdown, "notice-selection-rules")
    ]


def parse_demo_release_notices_from_doc(markdown: str) -> list[dict[str, Any]]:
    """Parse <!-- BEGIN demo-release-notices --> table from docs/security/notices.md."""
    return [
        {
            "component_id": cells[0],
            "version": cells[1],
            "distribution_scope": cells[2],
            "license_spdx": cells[3],
            "included_in_notices": cells[4].lower() == "true",
            "notice_attachment_path": cells[5],
        }
        for cells in _parse_marked_markdown_table(markdown, "demo-release-notices")
    ]


def parse_notice_failure_codes_from_doc(markdown: str) -> list[dict[str, Any]]:
    """Parse <!-- BEGIN notice-failure-codes --> table from docs/security/notices.md."""
    return [
        {
            "reason_code": cells[0],
            "blocks_release": cells[1].lower() == "true",
            "trigger_condition": cells[2],
        }
        for cells in _parse_marked_markdown_table(markdown, "notice-failure-codes")
    ]
