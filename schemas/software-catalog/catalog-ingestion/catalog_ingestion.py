"""Catalog ingestion contract (UAD-E10-WP22-T01, #731).

Stage versioned publisher/package/source snapshots with checksums, mapping
version, authorized redistribution policy and field-level provenance; only
eligible rows promote. Standard library only; Python 3.12+.

Rules:

* Every staged snapshot carries a checksum, a supported mapping version,
  field-level provenance and an authorized redistribution policy.
* Only eligible rows promote: rows quarantined for raw user records,
  missing consent metadata, unknown redistribution rights, unknown license,
  schema drift, checksum mismatch, incomplete provenance or identifier
  collisions never promote.
* Schema drift (an unsupported mapping version) quarantines the row; it
  does not refuse it. The row stages with reason ``schema_drift`` and never
  promotes, like the hardware catalog sibling (UAD-E08-WP21, case HCI-011).
* Unknown licensing quarantines the row: ``redistribution_policy.license``
  must be a non-empty string that is not a placeholder such as ``unknown``
  or ``NOASSERTION``. ``authorized: true`` alone is not enough.
* Repeated identical inputs are idempotent: the same snapshot staged twice
  yields ``idempotent`` and the stage count does not grow.
* Submitted, observed and inferred claims stay distinct stage rows.
* software_catalog stores product/release/package snapshots only; tenant,
  device, installation, serial and user keys are refused at any depth.
* Fixture tests verify contract mechanics only; no legal advice claimed.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "software_catalog"

SUPPORTED_MAPPING_VERSIONS = ("1.0.0",)
VALID_SOURCES = ("submitted", "observed", "inferred")

FORBIDDEN_KEY_SUBSTRINGS = ("tenant", "device", "install", "serial", "user")

_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

QUARANTINE_REASONS = (
    "raw_user_record",
    "consent_metadata_missing",
    "redistribution_rights_unknown",
    "license_unknown",
    "schema_drift",
    "checksum_mismatch",
    "provenance_incomplete",
    "identifier_collision",
)

# License values that do not identify a license. Compared after strip() and
# lower(). A missing, empty or non-string license is also unknown.
UNKNOWN_LICENSE_VALUES = frozenset({
    "unknown",
    "noassertion",
    "none",
    "unspecified",
    "unlicensed",
    "tbd",
    "n/a",
})


def license_is_known(policy: Any) -> bool:
    """Return True only when the policy names a license that is not a placeholder."""
    if not isinstance(policy, dict):
        return False
    value = policy.get("license")
    if not isinstance(value, str) or not value.strip():
        return False
    return value.strip().lower() not in UNKNOWN_LICENSE_VALUES


def find_forbidden_keys(payload: Any) -> list[str]:
    found: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            if isinstance(key, str):
                lowered = key.lower().replace("-", "_")
                if any(sub in lowered for sub in FORBIDDEN_KEY_SUBSTRINGS):
                    found.append(key)
            found.extend(find_forbidden_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            found.extend(find_forbidden_keys(item))
    return sorted(set(found))


def _snapshot_checksum(snapshot: dict[str, Any]) -> str:
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass
class CatalogIngestionStore:
    """In-memory staging and promotion store for catalog snapshots."""

    stages: dict[str, dict[str, Any]] = field(default_factory=dict)
    catalog_rows: dict[str, dict[str, Any]] = field(default_factory=dict)
    _id_counter: int = 0
    _identity_index: dict[tuple[str, str, str], str] = field(default_factory=dict)
    # Every stored stage by (identity, checksum, declared checksum, mapping_version): a replay of any
    # stored row, including a quarantined collision, is idempotent.
    _stage_keys: dict[tuple[tuple[str, str, str], str, Any, Any], str] = field(default_factory=dict)

    def _next_stage_id(self) -> str:
        self._id_counter += 1
        return f"stage-{self._id_counter}"

    # ---------------------------------------------------------------- ingestion

    def ingest(self, operation: dict[str, Any]) -> dict[str, Any]:
        feed = operation.get("feed")
        if not isinstance(feed, dict):
            return {"disposition": "refused", "reason": "malformed_manifest"}
        rows = feed.get("rows")
        if not isinstance(rows, list) or not rows:
            return {"disposition": "refused", "reason": "malformed_manifest"}
        forbidden = find_forbidden_keys(operation)
        if forbidden:
            return {"disposition": "refused", "reason": "forbidden_keys_found", "keys": forbidden}
        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(self._stage_row(row))
        return {"disposition": "accepted", "reason": "ok", "stages": results}

    def _stage_row(self, row: Any) -> dict[str, Any]:
        if not isinstance(row, dict):
            return {"disposition": "refused", "reason": "malformed_manifest"}
        publisher_id = str(row.get("publisher_id") or "")
        package_id = str(row.get("package_id") or "")
        source_id = str(row.get("source_id") or "")
        source = row.get("source")
        mapping_version = row.get("mapping_version")
        snapshot = row.get("snapshot")
        if not publisher_id or not package_id or not source_id:
            return {"disposition": "refused", "reason": "malformed_manifest"}
        if source not in VALID_SOURCES:
            return {"disposition": "refused", "reason": "invalid_source"}
        if not isinstance(snapshot, dict) or not snapshot:
            return {"disposition": "refused", "reason": "malformed_manifest"}
        declared_checksum = row.get("checksum")
        actual_checksum = _snapshot_checksum(snapshot)
        quarantine: list[str] = []
        if mapping_version not in SUPPORTED_MAPPING_VERSIONS:
            quarantine.append("schema_drift")
        if not isinstance(declared_checksum, str) or not declared_checksum:
            quarantine.append("checksum_mismatch")
        elif declared_checksum != actual_checksum:
            quarantine.append("checksum_mismatch")
        provenance = row.get("provenance")
        if isinstance(provenance, dict) and provenance:
            missing_fields = [key for key in snapshot if key not in provenance]
            if missing_fields:
                quarantine.append("provenance_incomplete")
        else:
            quarantine.append("provenance_incomplete")
        consent = row.get("consent")
        if not isinstance(consent, dict) or not consent.get("metadata_consent"):
            quarantine.append("consent_metadata_missing")
        policy = row.get("redistribution_policy")
        if not isinstance(policy, dict) or policy.get("authorized") is not True:
            quarantine.append("redistribution_rights_unknown")
        if not license_is_known(policy):
            quarantine.append("license_unknown")
        if row.get("raw") is True:
            quarantine.append("raw_user_record")
        identity = (publisher_id, package_id, source_id)
        existing = self._identity_index.get(identity)
        stored_mapping_version = mapping_version if isinstance(mapping_version, str) else None
        stored_declared = declared_checksum if isinstance(declared_checksum, str) else None
        stage_key = (identity, actual_checksum, stored_declared, stored_mapping_version)
        # The stage id counter advances on every staged row, replays included
        # (pinned by the contract tests), so allocate before the replay check.
        stage_id = self._next_stage_id()
        replayed = self._stage_keys.get(stage_key)
        if replayed is not None:
            return {"disposition": "idempotent", "reason": "ok", "stage_id": replayed}
        # A drifted stage is kept for review but is not an identity baseline:
        # a corrected row for the same identity must not collide with it.
        baseline_is_drift = (
            existing is not None and "schema_drift" in self.stages[existing]["quarantine"]
        )
        if existing is not None and not baseline_is_drift:
            quarantine.append("identifier_collision")
        stage = {
            "stage_id": stage_id,
            "publisher_id": publisher_id,
            "package_id": package_id,
            "source_id": source_id,
            "source": source,
            "mapping_version": stored_mapping_version,
            "checksum": actual_checksum,
            "declared_checksum": declared_checksum,
            "snapshot": dict(snapshot),
            "provenance": dict(provenance) if isinstance(provenance, dict) else {},
            "consent": dict(consent) if isinstance(consent, dict) else {},
            "redistribution_policy": dict(policy) if isinstance(policy, dict) else {},
            "raw": bool(row.get("raw")),
            "quarantine": sorted(set(quarantine)),
        }
        if existing is None or baseline_is_drift:
            self._identity_index[identity] = stage_id
        self.stages[stage_id] = stage
        self._stage_keys[stage_key] = stage_id
        return {"disposition": "accepted", "reason": "ok", "stage_id": stage_id}

    # ---------------------------------------------------------------- eligibility

    def eligible(self, operation: dict[str, Any]) -> dict[str, Any]:
        stage_id = str(operation.get("stage_id") or "")
        stage = self.stages.get(stage_id)
        if stage is None:
            return {"disposition": "refused", "reason": "unknown_stage_id"}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "eligible": not stage["quarantine"],
            "reasons": list(stage["quarantine"]),
        }

    # ---------------------------------------------------------------- promotion

    def promote(self, operation: dict[str, Any]) -> dict[str, Any]:
        stage_ids = operation.get("stage_ids")
        if not isinstance(stage_ids, list) or not stage_ids:
            stage_id = str(operation.get("stage_id") or "")
            stage_ids = [stage_id]
        promoted: list[dict[str, Any]] = []
        refusals: list[dict[str, Any]] = []
        for stage_id in stage_ids:
            stage = self.stages.get(str(stage_id))
            if stage is None:
                refusals.append({"stage_id": str(stage_id), "reason": "unknown_stage_id"})
                continue
            if stage["quarantine"]:
                refusals.append({"stage_id": stage["stage_id"], "reason": "row_not_eligible",
                                 "reasons": list(stage["quarantine"])})
                continue
            catalog_row = {
                "publisher_id": stage["publisher_id"],
                "package_id": stage["package_id"],
                "source_id": stage["source_id"],
                "source": stage["source"],
                "mapping_version": stage["mapping_version"],
                "checksum": stage["checksum"],
                "snapshot": dict(stage["snapshot"]),
                "provenance": dict(stage["provenance"]),
                "redistribution_policy": dict(stage["redistribution_policy"]),
                "promoted_from": stage["stage_id"],
            }
            self.catalog_rows[stage["stage_id"]] = catalog_row
            promoted.append(dict(catalog_row))
        return {
            "disposition": "accepted" if promoted else "refused",
            "reason": "ok" if promoted else "row_not_eligible",
            "promoted": promoted,
            "refusals": refusals,
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "ingest":
            return self.ingest(operation)
        if op_type == "eligible":
            return self.eligible(operation)
        if op_type == "promote":
            return self.promote(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
