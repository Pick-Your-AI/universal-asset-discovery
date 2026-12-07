"""Catalog update and correction playbook evaluator (UAD-E20-WP17-T01, #1520).

Covers UAD-E20-WP17 (#1515), UAD-E20-WP17-T01 (#1520), ST01 (#1527), and ST02 (#1528):
- Enforces three-collection isolation: hardware_catalog and software_catalog store
  product/version/alias/lifecycle/licensing records only and reject tenant, device,
  installation, unit serial, or raw observation keys at any depth.
- Verifies peer-reviewed product-version changes with immutable lineage, optimistic
  concurrency (expected_version), explicit unverified fields, and steward rollback.
- Replays versioned alias conflicts (preserving candidates and original evidence without
  silent merge), deprecated entries (keeping existing user_data observed references
  resolvable with original product/version evidence retained and zero inferred EOL),
  and unknown/unverified licensing (holding redistribution decisions even under public
  access while retaining claim and product/version evidence).
- Validates receipt dispositions fail-closed across the four closed states
  (observed_pass, expected_fail_blocked, not_run, not_supported) without ever
  granting operational approval.

Python 3.12+ standard library only. 100% offline, disposable/synthetic fixtures only.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
from pathlib import Path
import re
from typing import Any
import unicodedata

ROOT = Path(__file__).resolve().parents[2]
DOC_REL_PATH = "docs/release/catalog-maintenance.md"
EVALUATOR_REL_PATH = "tests/contracts/e20_wp17_and_verify_catalog_update_and_correction_playboo.py"
RECEIPT_REL_PATH = "tests/fixtures/release/e20-wp17/receipt.json"
DOC_PATH = ROOT / DOC_REL_PATH
RECEIPT_PATH = ROOT / RECEIPT_REL_PATH

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}$")

VALID_DISPOSITIONS: tuple[str, ...] = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)
THREE_SCHEMAS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
CATALOG_COLLECTIONS: tuple[str, ...] = (
    "hardware_catalog",
    "software_catalog",
)
DISPOSABLE_ENVIRONMENTS: tuple[str, ...] = (
    "staging_disposable",
    "local_lab_synthetic",
)
VALID_REASON_CODES: frozenset[str] = frozenset(
    {
        "errata_update",
        "typo_fix",
        "spec_clarification",
        "license_update",
        "source_retraction",
        "reclassification",
        "deprecation",
        "rollback_restoration",
    }
)
VALID_VERIFICATION_STATES: frozenset[str] = frozenset({"verified", "unverified", "unknown"})
VALID_RIGHTS_BASES: frozenset[str] = frozenset({"cleared", "synthetic"})
VALID_LIFECYCLE_STATUSES: frozenset[str] = frozenset(
    {"active", "maintained", "prerelease", "deprecated", "archived", "yanked", "restored", "unknown"}
)
VALID_LICENSE_KINDS: frozenset[str] = frozenset(
    {"declared", "missing", "unknown", "custom", "marketing_label_only"}
)
VALID_REDISTRIBUTION_DECISIONS: frozenset[str] = frozenset({"held", "approved", "denied"})
VALID_ALIAS_SCOPES: frozenset[str] = frozenset(
    {"product", "release", "package", "model", "family", "manufacturer"}
)
VALID_CLAIM_ORIGINS: frozenset[str] = frozenset({"submitted", "observed", "inferred"})

FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "serial_number",
        "unit_serial",
        "physical_serial",
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "principal_id",
        "enrollment_id",
        "observation_id",
        "user_observation",
        "device_observation",
        "installation_id",
        "installed_at",
        "installed_on",
        "host_id",
        "hostname",
        "mac_address",
        "raw_value",
        "raw_payload",
    }
)
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = ("serial", "install")

REQUIRED_INPUT_PATHS: tuple[str, ...] = (
    "docs/architecture/three-collections.md",
    "database/catalog/updates/catalog_updates.sql",
    "database/catalog/updates/fixtures/update-cases.json",
    "packages/uad_hardware_catalog_corrections/e08_wp25_catalog_corrections.py",
    "packages/uad_software_aliases/software_aliases.py",
    "packages/uad_lifecycle/lifecycle.py",
    "packages/uad_catalog_resolution/catalog_identity_resolution.py",
    "schemas/hardware-catalog/hardware-aliases/hardware-aliases.schema.json",
    "schemas/software-catalog/lifecycle-information/lifecycle-information.schema.json",
    "schemas/software-catalog/licensing-metadata/licensing-metadata.schema.json",
)
REQUIRED_ARTIFACT_PATHS: tuple[str, ...] = (
    DOC_REL_PATH,
    EVALUATOR_REL_PATH,
)


def sha256_of_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_of_path(path: Path) -> str:
    return sha256_of_bytes(path.read_bytes())


def normalize_alias_form(raw: str) -> str:
    """NFC-normalize, collapse whitespace, and casefold for conflict detection."""
    normalized = unicodedata.normalize("NFC", raw)
    return " ".join(normalized.split()).casefold()


def _is_valid_utc_iso(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return dt.tzinfo is not None


def _parse_utc_iso(value: str) -> datetime:
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    return datetime.fromisoformat(candidate)


def _is_pci_identifier_dict(payload: dict[str, Any], parent_key: str | None) -> bool:
    return payload.get("type") == "pci" or parent_key == "pci"


def find_forbidden_keys(payload: Any, *, _parent_key: str | None = None) -> list[str]:
    """Recursively detect unit serial, device observation, installation, or tenant keys.

    A 4-hex PCI ``device_id`` inside an explicit PCI identifier dictionary is
    the sole structural exception; all other occurrences are rejected.
    """
    found: list[str] = []
    if isinstance(payload, dict):
        is_pci = _is_pci_identifier_dict(payload, _parent_key)
        for key, value in payload.items():
            lowered = str(key).lower().replace("-", "_")
            exempt_pci_device = (
                is_pci
                and lowered == "device_id"
                and isinstance(value, str)
                and bool(HEX4_RE.fullmatch(value))
            )
            if not exempt_pci_device and value is not None:
                if lowered in FORBIDDEN_KEYS or any(
                    tok in lowered for tok in FORBIDDEN_KEY_SUBSTRINGS
                ):
                    found.append(str(key))
            found.extend(find_forbidden_keys(value, _parent_key=lowered))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item, _parent_key=_parent_key))
    return sorted(set(found))


def _refuse(decision: str, reason: str, **extra: Any) -> dict[str, Any]:
    out = {
        "disposition": "refused",
        "disposition_class": "expected_fail_blocked",
        "decision": decision,
        "reason": reason,
        "operational_approval_granted": False,
    }
    out.update(extra)
    return out


@dataclass
class CatalogMaintenanceRegistry:
    """In-memory dual-catalog maintenance engine preserving lineage and isolation."""

    entries: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    superseded_by: dict[tuple[str, str], str] = field(default_factory=dict)
    aliases: list[dict[str, Any]] = field(default_factory=list)
    lifecycle_history: dict[tuple[str, str], list[dict[str, Any]]] = field(default_factory=dict)
    licensing_claims: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)

    def _check_catalog_payload(self, catalog: Any, payload: dict[str, Any]) -> dict[str, Any] | None:
        if catalog not in CATALOG_COLLECTIONS:
            return _refuse("block_invalid_catalog_collection", f"unsupported_catalog:{catalog}")
        forbidden = find_forbidden_keys(payload)
        if forbidden:
            return _refuse(
                "block_forbidden_unit_or_tenant_data",
                "forbidden_unit_or_tenant_keys_in_catalog",
                forbidden_fields=forbidden,
            )
        return None

    def seed_product_version(self, record: dict[str, Any]) -> dict[str, Any]:
        catalog = record.get("catalog")
        guard = self._check_catalog_payload(catalog, record)
        if guard is not None:
            return guard

        subject_id = str(record.get("subject_id") or "").strip()
        product = str(record.get("product") or "").strip()
        product_version = str(record.get("product_version") or "").strip()
        source_id = str(record.get("source_id") or "").strip()
        source_record_id = str(record.get("source_record_id") or "").strip()
        evidence_checksum = str(record.get("evidence_checksum") or "").strip()
        recorded_at = record.get("recorded_at")
        rights_basis = record.get("rights_basis")
        if (
            not subject_id
            or not product
            or not product_version
            or not source_id
            or not source_record_id
            or not SHA256_RE.fullmatch(evidence_checksum)
            or not _is_valid_utc_iso(recorded_at)
            or rights_basis not in VALID_RIGHTS_BASES
        ):
            return _refuse("block_invalid_catalog_entry", "invalid_seed_entry_shape")

        key = (str(catalog), subject_id)
        if key in self.entries:
            return _refuse("block_duplicate_catalog_entry", f"duplicate_subject:{subject_id}")

        original_evidence = {
            "subject_id": subject_id,
            "product": product,
            "product_version": product_version,
            "source_id": source_id,
            "source_record_id": source_record_id,
            "evidence_checksum": evidence_checksum,
            "rights_basis": rights_basis,
            "recorded_at": recorded_at,
        }
        attributes = copy.deepcopy(record.get("attributes") or {})
        unverified_fields = sorted(set(str(x) for x in record.get("unverified_fields") or []))
        lifecycle_status = str(record.get("lifecycle_status") or "active")
        if lifecycle_status not in VALID_LIFECYCLE_STATUSES:
            return _refuse("block_invalid_lifecycle_status", f"invalid_status:{lifecycle_status}")

        self.entries[key] = {
            "catalog": catalog,
            "subject_id": subject_id,
            "product": product,
            "product_version": product_version,
            "version_seq": 1,
            "lifecycle_status": lifecycle_status,
            "eol_date": None,
            "eol_inferred": False,
            "verification_state": str(record.get("verification_state") or "verified"),
            "unverified_fields": unverified_fields,
            "attributes": attributes,
            "original_evidence": original_evidence,
            "revision_history": [],
        }
        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": "seeded_catalog_entry",
            "subject_id": subject_id,
            "version_seq": 1,
            "original_evidence_retained": True,
        }

    def apply_product_version_revision(self, operation: dict[str, Any]) -> dict[str, Any]:
        catalog = operation.get("catalog")
        guard = self._check_catalog_payload(catalog, operation)
        if guard is not None:
            return guard

        subject_id = str(operation.get("subject_id") or "").strip()
        key = (str(catalog), subject_id)
        entry = self.entries.get(key)
        if entry is None:
            return _refuse("block_unknown_catalog_subject", f"unknown_subject:{subject_id}")

        revision_id = str(operation.get("revision_id") or "").strip()
        proposer = str(operation.get("proposer") or "").strip()
        reviewer = str(operation.get("reviewer") or "").strip()
        reason_code = operation.get("reason_code")
        verification_state = operation.get("verification_state")
        rights_basis = operation.get("rights_basis")
        source_id = str(operation.get("source_id") or "").strip()
        source_record_id = str(operation.get("source_record_id") or "").strip()
        evidence_checksum = str(operation.get("evidence_checksum") or "").strip()
        recorded_at = operation.get("recorded_at")
        reviewed_at = operation.get("reviewed_at")
        expected_version = operation.get("expected_version")

        if (
            not revision_id
            or not proposer
            or not reviewer
            or proposer == reviewer
            or reason_code not in VALID_REASON_CODES
            or verification_state != "verified"
            or rights_basis not in VALID_RIGHTS_BASES
            or not source_id
            or not source_record_id
            or not SHA256_RE.fullmatch(evidence_checksum)
            or not _is_valid_utc_iso(recorded_at)
            or not _is_valid_utc_iso(reviewed_at)
        ):
            return _refuse(
                "block_unreviewed_or_stale_revision",
                "revision_lacks_distinct_peer_review_or_verified_provenance",
            )

        if expected_version != entry["version_seq"]:
            return _refuse(
                "block_unreviewed_or_stale_revision",
                f"version_conflict:expected={expected_version}:actual={entry['version_seq']}",
            )

        changes = operation.get("changes")
        if not isinstance(changes, dict) or not changes:
            return _refuse("block_invalid_revision_shape", "changes_must_be_nonempty_object")

        before_snapshot = {
            "version_seq": entry["version_seq"],
            "product_version": entry["product_version"],
            "attributes": copy.deepcopy(entry["attributes"]),
            "unverified_fields": list(entry["unverified_fields"]),
        }

        new_attributes = copy.deepcopy(entry["attributes"])
        new_attributes.update(copy.deepcopy(changes.get("attributes") or {}))
        new_product_version = str(changes.get("product_version") or entry["product_version"]).strip()
        new_unverified = sorted(
            set(str(x) for x in changes.get("unverified_fields", entry["unverified_fields"]))
        )

        new_seq = entry["version_seq"] + 1
        revision_record = {
            "revision_id": revision_id,
            "from_version_seq": entry["version_seq"],
            "to_version_seq": new_seq,
            "proposer": proposer,
            "reviewer": reviewer,
            "reason_code": reason_code,
            "verification_state": verification_state,
            "rights_basis": rights_basis,
            "source_id": source_id,
            "source_record_id": source_record_id,
            "evidence_checksum": evidence_checksum,
            "recorded_at": recorded_at,
            "reviewed_at": reviewed_at,
            "before": before_snapshot,
            "after": {
                "version_seq": new_seq,
                "product_version": new_product_version,
                "attributes": copy.deepcopy(new_attributes),
                "unverified_fields": new_unverified,
            },
        }
        entry["version_seq"] = new_seq
        entry["product_version"] = new_product_version
        entry["attributes"] = new_attributes
        entry["unverified_fields"] = new_unverified
        entry["revision_history"].append(revision_record)

        superseded_alias_id = operation.get("supersedes_subject_id")
        if isinstance(superseded_alias_id, str) and superseded_alias_id.strip():
            self.superseded_by[(str(catalog), superseded_alias_id.strip())] = subject_id

        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": "applied_reviewed_catalog_revision",
            "catalog": catalog,
            "subject_id": subject_id,
            "version_seq": new_seq,
            "original_evidence_retained": True,
            "unverified_fields": new_unverified,
            "operational_approval_granted": False,
        }

    def rollback_revision(self, operation: dict[str, Any]) -> dict[str, Any]:
        catalog = operation.get("catalog")
        guard = self._check_catalog_payload(catalog, operation)
        if guard is not None:
            return guard
        if operation.get("actor_role") != "catalog_steward":
            return _refuse("block_unauthorized_rollback", "steward_role_required")
        subject_id = str(operation.get("subject_id") or "").strip()
        entry = self.entries.get((str(catalog), subject_id))
        if entry is None or not entry["revision_history"]:
            return _refuse("block_unknown_catalog_subject", "nothing_to_roll_back")

        target_rev = entry["revision_history"][-1]["before"]
        return self.apply_product_version_revision(
            {
                "catalog": catalog,
                "subject_id": subject_id,
                "revision_id": operation.get("revision_id"),
                "expected_version": entry["version_seq"],
                "proposer": operation.get("proposer"),
                "reviewer": operation.get("reviewer"),
                "reason_code": "rollback_restoration",
                "verification_state": "verified",
                "rights_basis": operation.get("rights_basis", "synthetic"),
                "source_id": operation.get("source_id"),
                "source_record_id": operation.get("source_record_id"),
                "evidence_checksum": operation.get("evidence_checksum"),
                "recorded_at": operation.get("recorded_at"),
                "reviewed_at": operation.get("reviewed_at"),
                "changes": {
                    "product_version": target_rev["product_version"],
                    "attributes": copy.deepcopy(target_rev["attributes"]),
                    "unverified_fields": list(target_rev["unverified_fields"]),
                },
            }
        )

    def register_versioned_alias(self, operation: dict[str, Any]) -> dict[str, Any]:
        catalog = operation.get("catalog")
        guard = self._check_catalog_payload(catalog, operation)
        if guard is not None:
            return guard

        subject_id = str(operation.get("subject_id") or "").strip()
        entry = self.entries.get((str(catalog), subject_id))
        if entry is None:
            return _refuse("block_unknown_catalog_subject", f"unknown_subject:{subject_id}")

        alias_id = str(operation.get("alias_id") or "").strip()
        raw_alias = operation.get("alias")
        scope = operation.get("scope")
        claim_origin = operation.get("claim_origin")
        product_version = str(operation.get("product_version") or entry["product_version"]).strip()
        source_id = str(operation.get("source_id") or "").strip()
        effective_from = operation.get("effective_from")
        effective_until = operation.get("effective_until")

        if (
            not alias_id
            or not isinstance(raw_alias, str)
            or not raw_alias.strip()
            or scope not in VALID_ALIAS_SCOPES
            or claim_origin not in VALID_CLAIM_ORIGINS
            or not source_id
            or not _is_valid_utc_iso(effective_from)
            or (effective_until is not None and not _is_valid_utc_iso(effective_until))
        ):
            return _refuse("block_invalid_alias_shape", "invalid_versioned_alias_fields")

        if any(a["alias_id"] == alias_id for a in self.aliases):
            return _refuse("block_duplicate_alias", f"duplicate_alias_id:{alias_id}")

        norm = normalize_alias_form(raw_alias)
        record = {
            "alias_id": alias_id,
            "catalog": catalog,
            "subject_id": subject_id,
            "product_version": product_version,
            "raw_alias": raw_alias,
            "normalized_alias": norm,
            "scope": scope,
            "claim_origin": claim_origin,
            "source_id": source_id,
            "effective_from": effective_from,
            "effective_until": effective_until,
            "original_evidence": copy.deepcopy(entry["original_evidence"]),
        }
        self.aliases.append(record)

        conflicts = {
            a["subject_id"]
            for a in self.aliases
            if a["catalog"] == catalog
            and a["scope"] == scope
            and a["normalized_alias"] == norm
            and a["product_version"] == product_version
        }
        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": "registered_versioned_alias",
            "alias_id": alias_id,
            "conflict_detected": len(conflicts) > 1,
            "candidate_subjects": sorted(conflicts),
            "original_evidence_retained": True,
        }

    def lookup_versioned_alias(self, query: dict[str, Any]) -> dict[str, Any]:
        catalog = query.get("catalog")
        guard = self._check_catalog_payload(catalog, query)
        if guard is not None:
            return guard

        raw_alias = query.get("alias")
        scope = query.get("scope")
        product_version = str(query.get("product_version") or "").strip()
        as_of = query.get("as_of")
        if (
            not isinstance(raw_alias, str)
            or not raw_alias.strip()
            or scope not in VALID_ALIAS_SCOPES
            or not product_version
            or not _is_valid_utc_iso(as_of)
        ):
            return _refuse("block_invalid_alias_query", "invalid_alias_lookup_query")

        as_of_dt = _parse_utc_iso(str(as_of))
        norm = normalize_alias_form(raw_alias)
        matching = [
            a
            for a in self.aliases
            if a["catalog"] == catalog
            and a["scope"] == scope
            and a["normalized_alias"] == norm
            and a["product_version"] == product_version
            and _parse_utc_iso(a["effective_from"]) <= as_of_dt
        ]
        active: list[dict[str, Any]] = []
        expired: list[dict[str, Any]] = []
        for item in matching:
            until = item.get("effective_until")
            if until is not None and as_of_dt >= _parse_utc_iso(until):
                expired.append(item)
            else:
                active.append(item)

        active_subjects = list(dict.fromkeys(a["subject_id"] for a in active))
        if query.get("auto_merge_target"):
            if len(active_subjects) > 1:
                return _refuse(
                    "block_alias_conflict_auto_merge",
                    "conflicting_aliases_cannot_be_auto_merged",
                    candidates=active_subjects,
                    original_evidence_retained=True,
                )

        if not active_subjects and expired:
            return {
                "disposition": "accepted",
                "disposition_class": "observed_pass",
                "decision": "expired_alias_excluded_history_retained",
                "outcome": "expired",
                "conflict": False,
                "candidates": [],
                "expired_aliases": [a["alias_id"] for a in expired],
                "original_evidence_retained": True,
            }

        if len(active_subjects) > 1:
            return {
                "disposition": "accepted",
                "disposition_class": "observed_pass",
                "decision": "alias_conflict_candidates_preserved",
                "outcome": "candidates",
                "conflict": True,
                "candidates": [
                    {
                        "subject_id": a["subject_id"],
                        "alias_id": a["alias_id"],
                        "raw_alias": a["raw_alias"],
                        "product_version": a["product_version"],
                        "original_evidence": copy.deepcopy(a["original_evidence"]),
                    }
                    for a in active
                ],
                "original_evidence_retained": True,
            }

        if len(active_subjects) == 1:
            return {
                "disposition": "accepted",
                "disposition_class": "observed_pass",
                "decision": "alias_matched_single_subject",
                "outcome": "matched",
                "conflict": False,
                "subject_id": active_subjects[0],
                "candidates": active_subjects,
                "original_evidence_retained": True,
            }

        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": "alias_unmatched",
            "outcome": "unmatched",
            "conflict": False,
            "candidates": [],
            "original_evidence_retained": True,
        }

    def transition_lifecycle(self, operation: dict[str, Any]) -> dict[str, Any]:
        catalog = operation.get("catalog")
        guard = self._check_catalog_payload(catalog, operation)
        if guard is not None:
            return guard

        subject_id = str(operation.get("subject_id") or "").strip()
        key = (str(catalog), subject_id)
        entry = self.entries.get(key)
        if entry is None:
            return _refuse("block_unknown_catalog_subject", f"unknown_subject:{subject_id}")

        to_status = operation.get("to_status")
        claim_origin = operation.get("claim_origin")
        source_id = str(operation.get("source_id") or "").strip()
        as_of = operation.get("as_of")
        if (
            to_status not in VALID_LIFECYCLE_STATUSES
            or claim_origin not in VALID_CLAIM_ORIGINS
            or not source_id
            or not _is_valid_utc_iso(as_of)
        ):
            return _refuse("block_invalid_lifecycle_transition", "invalid_lifecycle_claim")

        if operation.get("synthesize_eol_date"):
            return _refuse("block_inferred_eol_date", "eol_dates_are_never_inferred")

        prev_status = entry["lifecycle_status"]
        change = {
            "from_status": prev_status,
            "to_status": to_status,
            "as_of": as_of,
            "claim_origin": claim_origin,
            "source_id": source_id,
            "cohort": operation.get("cohort"),
            "replacement_subject_id": operation.get("replacement_subject_id"),
            "eol_date": operation.get("eol_date"),
            "eol_inferred": False,
        }
        self.lifecycle_history.setdefault(key, []).append(change)
        entry["lifecycle_status"] = to_status
        if operation.get("eol_date") is not None:
            entry["eol_date"] = operation["eol_date"]
        entry["eol_inferred"] = False

        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": "deprecated_entry_retained" if to_status in ("deprecated", "archived", "yanked") else "lifecycle_transition_recorded",
            "catalog": catalog,
            "subject_id": subject_id,
            "from_status": prev_status,
            "to_status": to_status,
            "eol_inferred": False,
            "original_evidence_retained": True,
        }

    def record_licensing_claim(self, operation: dict[str, Any]) -> dict[str, Any]:
        catalog = operation.get("catalog", "software_catalog")
        if catalog != "software_catalog":
            return _refuse("block_invalid_catalog_collection", "licensing_belongs_to_software_catalog")
        guard = self._check_catalog_payload(catalog, operation)
        if guard is not None:
            return guard

        subject_id = str(operation.get("subject_id") or "").strip()
        key = ("software_catalog", subject_id)
        entry = self.entries.get(key)
        if entry is None:
            return _refuse("block_unknown_catalog_subject", f"unknown_subject:{subject_id}")

        claim_id = str(operation.get("license_claim_id") or "").strip()
        claim_origin = operation.get("claim_origin")
        declared = operation.get("declared_license")
        source_revision = str(operation.get("source_revision") or "").strip()
        claim_text_ref = str(operation.get("claim_text_ref") or "").strip()
        if (
            not claim_id
            or claim_origin not in VALID_CLAIM_ORIGINS
            or not isinstance(declared, dict)
            or not source_revision
            or not claim_text_ref
        ):
            return _refuse("block_invalid_license_claim", "invalid_licensing_claim_shape")

        spdx = declared.get("spdx")
        custom_ref = declared.get("custom_text_ref")
        marketing = declared.get("marketing_label")
        if spdx:
            license_kind = "declared"
        elif custom_ref:
            license_kind = "custom"
        elif marketing:
            license_kind = "marketing_label_only"
        elif declared.get("unknown"):
            license_kind = "unknown"
        else:
            license_kind = "missing"

        claim_record = {
            "license_claim_id": claim_id,
            "subject_id": subject_id,
            "product_version": entry["product_version"],
            "claim_origin": claim_origin,
            "declared_license": copy.deepcopy(declared),
            "license_kind": license_kind,
            "public_access": bool(operation.get("public_access", False)),
            "source_revision": source_revision,
            "claim_text_ref": claim_text_ref,
            "concluded_review": None,
            "redistribution_decision": {
                "decision": "held",
                "reason": "unreviewed_or_unknown_license_held_public_access_not_a_grant",
                "actor": None,
                "at": None,
            },
            "original_evidence": copy.deepcopy(entry["original_evidence"]),
        }
        self.licensing_claims[key] = claim_record
        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": "unknown_licensing_held_evidence_retained"
            if license_kind != "declared"
            else "declared_licensing_held_pending_review",
            "license_kind": license_kind,
            "redistribution_decision": "held",
            "original_evidence_retained": True,
        }

    def evaluate_redistribution_decision(self, operation: dict[str, Any]) -> dict[str, Any]:
        catalog = operation.get("catalog", "software_catalog")
        if catalog != "software_catalog":
            return _refuse("block_invalid_catalog_collection", "licensing_belongs_to_software_catalog")
        guard = self._check_catalog_payload(catalog, operation)
        if guard is not None:
            return guard

        subject_id = str(operation.get("subject_id") or "").strip()
        claim = self.licensing_claims.get(("software_catalog", subject_id))
        if claim is None:
            return _refuse("block_unknown_license_claim", f"missing_license_claim:{subject_id}")

        requested_decision = operation.get("decision")
        if requested_decision not in VALID_REDISTRIBUTION_DECISIONS:
            return _refuse("block_invalid_license_decision", f"invalid_decision:{requested_decision}")

        reviewer = str(operation.get("reviewer") or "").strip()
        reviewed_at = operation.get("reviewed_at")
        concluded_spdx = operation.get("concluded_spdx")

        if requested_decision == "approved":
            if (
                claim["license_kind"] in ("unknown", "missing", "custom", "marketing_label_only")
                and not concluded_spdx
            ) or not reviewer or not _is_valid_utc_iso(reviewed_at):
                return _refuse(
                    "block_unknown_license_approval",
                    "unknown_or_unreviewed_license_cannot_be_approved",
                    redistribution_decision=claim["redistribution_decision"]["decision"],
                    original_evidence_retained=True,
                )

        claim["concluded_review"] = {
            "reviewer": reviewer,
            "at": reviewed_at,
            "concluded_spdx": concluded_spdx,
        }
        claim["redistribution_decision"] = {
            "decision": requested_decision,
            "reason": str(operation.get("reason") or "explicit_review"),
            "actor": reviewer,
            "at": reviewed_at,
        }
        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": f"redistribution_decision_{requested_decision}",
            "redistribution_decision": requested_decision,
            "original_evidence_retained": True,
        }

    def resolve_user_observation(self, observation_ref: dict[str, Any]) -> dict[str, Any]:
        """Resolve an existing user_data observation reference read-only against catalogs."""
        if observation_ref.get("collection") != "user_data":
            return _refuse("block_invalid_observation_collection", "observed_references_must_live_in_user_data")

        catalog = str(observation_ref.get("catalog") or "")
        subject_id = str(observation_ref.get("subject_id") or "")
        if catalog not in CATALOG_COLLECTIONS or not subject_id:
            return _refuse("block_invalid_observation_reference", "missing_catalog_or_subject")

        resolved_id = subject_id
        visited: set[str] = set()
        while (catalog, resolved_id) in self.superseded_by and resolved_id not in visited:
            visited.add(resolved_id)
            resolved_id = self.superseded_by[(catalog, resolved_id)]

        entry = self.entries.get((catalog, resolved_id))
        if entry is None:
            return {
                "resolvable": False,
                "decision": "broken_observed_reference",
                "original_subject_id": subject_id,
                "resolved_subject_id": None,
            }
        return {
            "resolvable": True,
            "decision": "observed_reference_resolvable",
            "observation_id": observation_ref.get("observation_id"),
            "original_subject_id": subject_id,
            "resolved_subject_id": resolved_id,
            "original_product_version": observation_ref.get("product_version"),
            "current_product_version": entry["product_version"],
            "lifecycle_status": entry["lifecycle_status"],
            "original_evidence_retained": True,
            "original_evidence": copy.deepcopy(entry["original_evidence"]),
        }


def _build_default_synthetic_registry() -> CatalogMaintenanceRegistry:
    reg = CatalogMaintenanceRegistry()
    reg.seed_product_version(
        {
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-cpu-a",
            "product": "Example Compute CPU A",
            "product_version": "rev-a0",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_record_id": "synth-hw-seed-cpu-a-001",
            "evidence_checksum": "sha256:" + "1" * 64,
            "rights_basis": "synthetic",
            "recorded_at": "2026-06-01T00:00:00Z",
            "attributes": {"architecture": "x86_64", "logical_processors": 8},
            "unverified_fields": ["boost_clock_mhz"],
        }
    )
    reg.seed_product_version(
        {
            "catalog": "hardware_catalog",
            "subject_id": "hw-prod-synth-gpu-legacy",
            "product": "Example Legacy Accelerator",
            "product_version": "rev-1",
            "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
            "source_record_id": "synth-hw-seed-gpu-legacy-001",
            "evidence_checksum": "sha256:" + "2" * 64,
            "rights_basis": "synthetic",
            "recorded_at": "2026-06-01T00:00:00Z",
            "attributes": {"bus": "pcie", "vram_gib": 8},
            "unverified_fields": [],
        }
    )
    reg.seed_product_version(
        {
            "catalog": "software_catalog",
            "subject_id": "sw-rel-synth-agent-1.0.0",
            "product": "ExampleDiscoveryAgent",
            "product_version": "1.0.0",
            "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
            "source_record_id": "synth-sw-seed-agent-100",
            "evidence_checksum": "sha256:" + "3" * 64,
            "rights_basis": "synthetic",
            "recorded_at": "2026-06-01T00:00:00Z",
            "attributes": {"ecosystem": "deb", "passive_only": True},
            "unverified_fields": ["sbom_attestation"],
        }
    )
    reg.seed_product_version(
        {
            "catalog": "software_catalog",
            "subject_id": "sw-rel-synth-fork-alpha-1.0.0",
            "product": "SynthRuntimeAlpha",
            "product_version": "1.0.0",
            "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
            "source_record_id": "synth-sw-seed-fork-alpha-100",
            "evidence_checksum": "sha256:" + "4" * 64,
            "rights_basis": "synthetic",
            "recorded_at": "2026-06-01T00:00:00Z",
            "attributes": {"ecosystem": "oci", "publisher": "SynthPublisherOne"},
            "unverified_fields": [],
        }
    )
    reg.seed_product_version(
        {
            "catalog": "software_catalog",
            "subject_id": "sw-rel-synth-fork-beta-1.0.0",
            "product": "SynthRuntimeBeta",
            "product_version": "1.0.0",
            "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
            "source_record_id": "synth-sw-seed-fork-beta-100",
            "evidence_checksum": "sha256:" + "5" * 64,
            "rights_basis": "synthetic",
            "recorded_at": "2026-06-01T00:00:00Z",
            "attributes": {"ecosystem": "oci", "publisher": "SynthPublisherTwo"},
            "unverified_fields": [],
        }
    )
    return reg


def evaluate_catalog_control(scenario: dict[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate one catalog maintenance scenario fail-closed."""
    if not isinstance(scenario, dict):
        return _refuse("block_invalid_scenario", "scenario_must_be_object")

    env = scenario.get("environment", "staging_disposable")
    if env not in DISPOSABLE_ENVIRONMENTS:
        return {
            "disposition": "refused",
            "disposition_class": "not_supported",
            "decision": "block_out_of_scope_live_environment",
            "reason": f"environment_not_disposable:{env}",
            "operational_approval_granted": False,
            "original_evidence_retained": True,
            "observed_references_resolvable": True,
            "zero_unit_data_in_catalogs": True,
        }

    if scenario.get("operational_approval_granted") is True:
        return _refuse(
            "block_operational_approval_claim",
            "synthetic_catalog_playbook_never_grants_operational_approval",
        )

    if "disposition" in scenario and scenario["disposition"] not in VALID_DISPOSITIONS:
        return _refuse(
            "block_unknown_disposition",
            f"unknown_disposition:{scenario['disposition']}",
        )

    scenario_kind = scenario.get("scenario_kind")
    reg = _build_default_synthetic_registry()
    obs_refs = list(scenario.get("observed_references") or [])

    if scenario_kind == "reviewed_revision_and_rollback":
        hw_res = reg.apply_product_version_revision(scenario["hardware_revision"])
        if hw_res["disposition"] != "accepted":
            return hw_res
        sw_res = reg.apply_product_version_revision(scenario["software_revision"])
        if sw_res["disposition"] != "accepted":
            return sw_res
        rb_res = reg.rollback_revision(scenario["rollback_operation"])
        if rb_res["disposition"] != "accepted":
            return rb_res
        resolved = [reg.resolve_user_observation(ref) for ref in obs_refs]
        all_resolvable = all(r.get("resolvable") is True for r in resolved)
        if not all_resolvable:
            return _refuse("block_broken_observed_reference", "observed_reference_unresolvable")
        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": "verified_dual_catalog_lineage_and_rollback",
            "hardware_version_seq": rb_res["version_seq"] if rb_res["catalog"] == "hardware_catalog" else hw_res["version_seq"],
            "software_version_seq": sw_res["version_seq"],
            "original_evidence_retained": True,
            "observed_references_resolvable": True,
            "zero_unit_data_in_catalogs": True,
            "operational_approval_granted": False,
        }

    if scenario_kind == "versioned_alias_conflict":
        for alias_op in scenario.get("aliases", []):
            res = reg.register_versioned_alias(alias_op)
            if res["disposition"] != "accepted":
                return res
        lookup = reg.lookup_versioned_alias(scenario["lookup_query"])
        if lookup["disposition"] != "accepted":
            return lookup
        if not lookup.get("conflict") or len(lookup.get("candidates", [])) < 2:
            return _refuse("block_missing_alias_conflict", "expected_conflicting_candidates")
        resolved = [reg.resolve_user_observation(ref) for ref in obs_refs]
        if not all(r.get("resolvable") is True for r in resolved):
            return _refuse("block_broken_observed_reference", "observed_reference_unresolvable")
        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": lookup["decision"],
            "candidate_count": len(lookup["candidates"]),
            "original_evidence_retained": True,
            "observed_references_resolvable": True,
            "zero_unit_data_in_catalogs": True,
            "operational_approval_granted": False,
        }

    if scenario_kind == "deprecated_entry_replay":
        for transition in scenario.get("transitions", []):
            res = reg.transition_lifecycle(transition)
            if res["disposition"] != "accepted":
                return res
        resolved = [reg.resolve_user_observation(ref) for ref in obs_refs]
        if not all(r.get("resolvable") is True for r in resolved):
            return _refuse("block_broken_observed_reference", "deprecated_entry_broke_observed_ref")
        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": "deprecated_entry_resolvable_evidence_retained",
            "resolved_statuses": [r["lifecycle_status"] for r in resolved],
            "eol_inferred": False,
            "original_evidence_retained": True,
            "observed_references_resolvable": True,
            "zero_unit_data_in_catalogs": True,
            "operational_approval_granted": False,
        }

    if scenario_kind == "unknown_licensing_replay":
        claim_res = reg.record_licensing_claim(scenario["license_claim"])
        if claim_res["disposition"] != "accepted":
            return claim_res
        if claim_res.get("redistribution_decision") != "held":
            return _refuse("block_unexpected_license_grant", "unknown_license_must_remain_held")
        resolved = [reg.resolve_user_observation(ref) for ref in obs_refs]
        if not all(r.get("resolvable") is True for r in resolved):
            return _refuse("block_broken_observed_reference", "observed_reference_unresolvable")
        return {
            "disposition": "accepted",
            "disposition_class": "observed_pass",
            "decision": claim_res["decision"],
            "redistribution_decision": claim_res["redistribution_decision"],
            "original_evidence_retained": True,
            "observed_references_resolvable": True,
            "zero_unit_data_in_catalogs": True,
            "operational_approval_granted": False,
        }

    if scenario_kind == "unit_data_in_catalog_attempt":
        return reg.apply_product_version_revision(scenario["revision"])

    if scenario_kind == "unreviewed_or_stale_revision_attempt":
        return reg.apply_product_version_revision(scenario["revision"])

    if scenario_kind == "alias_conflict_auto_merge_attempt":
        for alias_op in scenario.get("aliases", []):
            res = reg.register_versioned_alias(alias_op)
            if res["disposition"] != "accepted":
                return res
        return reg.lookup_versioned_alias(scenario["lookup_query"])

    if scenario_kind == "unknown_license_approval_attempt":
        claim_res = reg.record_licensing_claim(scenario["license_claim"])
        if claim_res["disposition"] != "accepted":
            return claim_res
        return reg.evaluate_redistribution_decision(scenario["decision_request"])

    if scenario_kind == "deferred_live_postgres":
        return {
            "disposition": "deferred",
            "disposition_class": "not_run",
            "decision": "not_run_offline_postgres_unset",
            "operational_approval_granted": False,
            "original_evidence_retained": True,
            "observed_references_resolvable": True,
            "zero_unit_data_in_catalogs": True,
        }

    return _refuse("block_unknown_scenario_kind", f"unknown_scenario_kind:{scenario_kind}")


def validate_catalog_maintenance_receipt(
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Validate receipt integrity, pinned digests, three-schema boundaries, and controls."""
    violations: list[str] = []

    if receipt.get("owner") != "RELEASE_MANAGER":
        violations.append("owner_must_be_RELEASE_MANAGER")
    if receipt.get("environment") not in DISPOSABLE_ENVIRONMENTS:
        violations.append(f"non_disposable_environment:{receipt.get('environment')}")
    if receipt.get("operational_approval_granted") is not False:
        violations.append("operational_approval_granted_must_be_false")
    if receipt.get("implicit_approval_allowed") is not False:
        violations.append("implicit_approval_allowed_must_be_false")
    if receipt.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_must_be_true")
    if receipt.get("compute_opt_in_required") is not True:
        violations.append("compute_opt_in_required_must_be_true")

    source = receipt.get("source") or {}
    if not COMMIT_SHA_RE.fullmatch(str(source.get("commit_sha") or "")):
        violations.append("invalid_source_commit_sha")

    # Verify pinned input digests against disk.
    input_digests = receipt.get("input_digests")
    if not isinstance(input_digests, dict):
        violations.append("missing_input_digests")
        input_digests = {}
    for rel_path in REQUIRED_INPUT_PATHS:
        if rel_path not in input_digests:
            violations.append(f"missing_input_digest:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        actual_digest = sha256_of_path(target)
        if input_digests[rel_path] != actual_digest:
            violations.append(f"input_digest_mismatch:{rel_path}")

    # Verify artifact hashes against disk.
    artifact_hashes = receipt.get("artifact_hashes")
    if not isinstance(artifact_hashes, dict):
        violations.append("missing_artifact_hashes")
        artifact_hashes = {}
    for rel_path in REQUIRED_ARTIFACT_PATHS:
        if rel_path not in artifact_hashes:
            violations.append(f"missing_artifact_hash:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            violations.append(f"missing_artifact_file:{rel_path}")
            continue
        actual_digest = sha256_of_path(target)
        if artifact_hashes[rel_path] != actual_digest:
            violations.append(f"artifact_hash_mismatch:{rel_path}")

    # Verify collections boundary declaration and zero unit data in catalog snapshots.
    boundary = receipt.get("collections_boundary") or {}
    if tuple(boundary.get("separated_schemas") or ()) != THREE_SCHEMAS:
        violations.append("invalid_separated_schemas")
    if boundary.get("unit_records_confined_to") != "user_data":
        violations.append("unit_records_not_confined_to_user_data")
    if boundary.get("zero_unit_data_in_catalogs") is not True:
        violations.append("zero_unit_data_in_catalogs_must_be_true")
    if boundary.get("observed_references_resolvable") is not True:
        violations.append("observed_references_resolvable_must_be_true")

    catalog_snapshots = receipt.get("catalog_snapshots") or {}
    for col in CATALOG_COLLECTIONS:
        if col not in catalog_snapshots:
            violations.append(f"missing_catalog_snapshot:{col}")
            continue
        forbidden = find_forbidden_keys(catalog_snapshots[col])
        if forbidden:
            violations.append(f"forbidden_keys_in_snapshot:{col}:{','.join(forbidden)}")

    # Verify synthetic checks and fail-closed disposition rules.
    checks = receipt.get("checks")
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
        checks = []

    non_covered_cases = receipt.get("non_covered_cases")
    if not isinstance(non_covered_cases, dict):
        violations.append("missing_non_covered_cases")
        non_covered_cases = {}

    for check in checks:
        cid = str(check.get("id") or "?")
        expected = check.get("expected_disposition")
        actual = check.get("actual_disposition")
        if expected not in VALID_DISPOSITIONS or actual not in VALID_DISPOSITIONS:
            violations.append(f"UNKNOWN_DISPOSITION_REJECTED:{cid}")
            continue

        kind = check.get("kind")
        if kind == "negative_control" and actual != "expected_fail_blocked":
            violations.append(f"NEGATIVE_CONTROL_FAILED_RECEIPT_BLOCKED:{cid}")
            continue
        if expected != actual:
            violations.append(f"disposition_mismatch:{cid}:{expected}!={actual}")

        if actual in ("not_run", "not_supported") and cid not in non_covered_cases:
            violations.append(f"non_covered_case_undocumented:{cid}")

        scenario = check.get("input_scenario")
        if not isinstance(scenario, dict):
            violations.append(f"missing_input_scenario:{cid}")
            continue
        outcome = evaluate_catalog_control(scenario)
        if outcome.get("disposition_class") != actual:
            violations.append(
                f"scenario_disposition_mismatch:{cid}:{outcome.get('disposition_class')}!={actual}"
            )
        if check.get("observed_decision") != outcome.get("decision"):
            violations.append(
                f"scenario_decision_mismatch:{cid}:{outcome.get('decision')}!={check.get('observed_decision')}"
            )
        if outcome.get("operational_approval_granted") is not False:
            violations.append(f"unexpected_operational_approval:{cid}")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "operational_approval_granted": False,
        "checked_controls": len(checks),
    }
