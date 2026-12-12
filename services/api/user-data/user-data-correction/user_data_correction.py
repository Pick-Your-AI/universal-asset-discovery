"""Authorized user_data corrections (#521 / UAD-E07-WP16-T01).

Stdlib-only Python 3.12 versioned contract, not a database binding. DDL,
authorization and retention wiring belong to the PostgreSQL/API owners.
Builds on, without changing them:

* #514 device observations (schemas/user-data/device-observations/): the
  original observation is immutable and always retained with its lineage.
* #519 scoped user_data access (services/api/user-data/user-data-access/):
  the claim's tenant is the data boundary; corrections fail closed for any
  record outside the caller's tenant.
* #282 conflict resolution (packages/uad_conflict_resolution/): superseding
  values are append-only decisions with actor, reason and evidence.

Rules (all fail closed):

1. Only ``owner``, ``admin`` and ``operator`` may correct; ``member`` is
   refused with ``unauthorized_role``. Every correction names its actor and
   reason and carries evidence entries with source and recorded time.
2. Corrections are append-only superseding records: the original observation
   is never overwritten. The corrected value becomes current only within the
   authorized tenant's view; other tenants see nothing.
3. Concurrent edits do not overwrite: a correction must name the base
   version it supersedes; a stale base version is refused with
   ``stale_version``.
4. Rollback is itself a superseding correction that restores the previous
   value; the correction and the rollback both remain on record, so evidence
   is preserved at every step. Only the current correction can be rolled
   back: if a later correction superseded it, the rollback is refused with
   ``stale_version``; a correction that was already rolled back is refused
   with ``already_rolled_back``.
5. As-of queries return the value that was current at the asked time,
   before and after corrections.
6. Shared catalog records are never touched: no operation in this contract
   can mutate hardware_catalog or software_catalog records.

Fixture tests verify contract mechanics only; they claim no policy or legal
compliance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

CONTRACT_VERSION = "1.0.0"
COLLECTION = "user_data"

CORRECTION_ROLES = frozenset({"owner", "admin", "operator"})

ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def _is_iso_utc(value: Any) -> bool:
    return isinstance(value, str) and bool(ISO_DT_RE.fullmatch(value))


@dataclass
class CorrectionStore:
    """In-memory correction ledger over tenant-scoped observations."""

    observations: dict[str, dict[str, Any]] = field(default_factory=dict)
    corrections: dict[str, dict[str, Any]] = field(default_factory=dict)
    entries: list[dict[str, Any]] = field(default_factory=list)

    # -- seeding ----------------------------------------------------------------

    def seed_observation(self, operation: dict[str, Any]) -> dict[str, Any]:
        observation = operation.get("observation")
        if not isinstance(observation, dict):
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        observation_id = str(observation.get("observation_id") or "")
        tenant_id = str(observation.get("tenant_id") or "")
        device_uuid = str(observation.get("device_uuid") or "")
        subject = str(observation.get("subject") or "")
        if not observation_id or not tenant_id or not device_uuid or not subject:
            return {"disposition": "refused", "reason": "invalid_observation_shape"}
        if observation_id in self.observations:
            return {"disposition": "refused", "reason": "duplicate_observation"}
        record = {
            "observation_id": observation_id,
            "tenant_id": tenant_id,
            "device_uuid": device_uuid,
            "subject": subject,
            "value": observation.get("value"),
            "original_value": observation.get("value"),
            "original_version": 1,
            "version": 1,
            "observed_at": observation.get("observed_at"),
        }
        self.observations[observation_id] = record
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def _scope(self, claim: Any) -> tuple[str, str] | str:
        """Return (tenant_id, role) or a refusal reason."""
        if not isinstance(claim, dict):
            return "invalid_claim_shape"
        tenant_id = str(claim.get("tenant_id") or "")
        role = str(claim.get("role") or "")
        if not tenant_id or not role:
            return "invalid_claim_shape"
        return (tenant_id, role)

    # -- corrections --------------------------------------------------------------

    def correct_observation(self, operation: dict[str, Any]) -> dict[str, Any]:
        scope = self._scope(operation.get("claim"))
        if isinstance(scope, str):
            return {"disposition": "refused", "reason": scope}
        tenant_id, role = scope
        if role not in CORRECTION_ROLES:
            return {"disposition": "refused", "reason": "unauthorized_role"}

        observation_id = str(operation.get("observation_id") or "")
        record = self.observations.get(observation_id)
        if record is None or record["tenant_id"] != tenant_id:
            # Same refusal for unknown and cross-tenant; the audit log holds
            # the detail. Fail closed, leak nothing.
            return {"disposition": "refused", "reason": "cross_tenant_or_unknown"}

        actor = str(operation.get("actor") or "").strip()
        reason = str(operation.get("reason") or "").strip()
        field_name = str(operation.get("field") or "").strip()
        if not actor or not reason or not field_name:
            return {"disposition": "refused", "reason": "invalid_correction_shape"}
        corrected_value = operation.get("corrected_value")
        if corrected_value is None:
            return {"disposition": "refused", "reason": "invalid_correction_shape"}
        base_version = operation.get("base_version")
        if not isinstance(base_version, int) or base_version != record["version"]:
            return {"disposition": "refused", "reason": "stale_version"}
        evidence = operation.get("evidence", [])
        if not isinstance(evidence, list) or not evidence:
            return {"disposition": "refused", "reason": "missing_evidence"}
        validated_evidence: list[dict[str, Any]] = []
        for item in evidence:
            if not isinstance(item, dict) or not str(item.get("source_id", "")).strip():
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            if not _is_iso_utc(item.get("recorded_at")):
                return {"disposition": "refused", "reason": "invalid_evidence_shape"}
            validated_evidence.append({
                "source_id": str(item["source_id"]),
                "recorded_at": item["recorded_at"],
            })
        corrected_at = operation.get("corrected_at")
        if not _is_iso_utc(corrected_at):
            return {"disposition": "refused", "reason": "invalid_correction_shape"}

        correction_id = str(operation.get("correction_id") or f"corr-{observation_id}-{record['version'] + 1}")
        if correction_id in self.corrections:
            return {"disposition": "refused", "reason": "duplicate_correction_id"}

        previous = {
            "value": record["value"],
            "version": record["version"],
        }
        correction = {
            "correction_id": correction_id,
            "observation_id": observation_id,
            "field": field_name,
            "previous_value": previous["value"],
            "corrected_value": corrected_value,
            "base_version": base_version,
            "new_version": base_version + 1,
            "actor": actor,
            "role": role,
            "reason": reason,
            "evidence": validated_evidence,
            "corrected_at": corrected_at,
            "rollback_of": None,
        }
        self.corrections[correction_id] = correction
        self.entries.append(dict(correction))
        record["value"] = corrected_value
        record["version"] = correction["new_version"]
        return {"disposition": "accepted", "reason": "ok", "correction": dict(correction)}

    def rollback_correction(self, operation: dict[str, Any]) -> dict[str, Any]:
        scope = self._scope(operation.get("claim"))
        if isinstance(scope, str):
            return {"disposition": "refused", "reason": scope}
        tenant_id, role = scope
        if role not in CORRECTION_ROLES:
            return {"disposition": "refused", "reason": "unauthorized_role"}

        correction_id = str(operation.get("correction_id") or "")
        correction = self.corrections.get(correction_id)
        if correction is None:
            return {"disposition": "refused", "reason": "unknown_correction"}
        record = self.observations.get(correction["observation_id"])
        if record is None or record["tenant_id"] != tenant_id:
            return {"disposition": "refused", "reason": "cross_tenant_or_unknown"}
        if correction["rollback_of"] is not None:
            return {"disposition": "refused", "reason": "already_rolled_back"}

        actor = str(operation.get("actor") or "").strip()
        reason = str(operation.get("reason") or "").strip()
        rolled_back_at = operation.get("rolled_back_at")
        if not actor or not reason or not _is_iso_utc(rolled_back_at):
            return {"disposition": "refused", "reason": "invalid_correction_shape"}

        rollback_id = str(operation.get("rollback_id") or f"rollback-{correction_id}")
        if rollback_id in self.corrections:
            return {"disposition": "refused", "reason": "duplicate_correction_id"}
        if any(entry["rollback_of"] == correction_id for entry in self.corrections.values()):
            return {"disposition": "refused", "reason": "already_rolled_back"}
        if record["version"] != correction["new_version"]:
            # A later correction superseded this one; restoring this
            # correction's previous value would silently discard it.
            return {"disposition": "refused", "reason": "stale_version"}

        rollback = {
            "correction_id": rollback_id,
            "observation_id": correction["observation_id"],
            "field": correction["field"],
            "previous_value": correction["corrected_value"],
            "corrected_value": correction["previous_value"],
            "base_version": record["version"],
            "new_version": record["version"] + 1,
            "actor": actor,
            "role": role,
            "reason": reason,
            "evidence": [dict(item) for item in correction["evidence"]],
            "corrected_at": rolled_back_at,
            "rollback_of": correction_id,
        }
        self.corrections[rollback_id] = rollback
        self.entries.append(dict(rollback))
        record["value"] = rollback["corrected_value"]
        record["version"] = rollback["new_version"]
        return {"disposition": "accepted", "reason": "ok", "correction": dict(rollback)}

    # -- views --------------------------------------------------------------------

    def view_observation(self, operation: dict[str, Any]) -> dict[str, Any]:
        scope = self._scope(operation.get("claim"))
        if isinstance(scope, str):
            return {"disposition": "refused", "reason": scope}
        tenant_id, _role = scope
        observation_id = str(operation.get("observation_id") or "")
        record = self.observations.get(observation_id)
        if record is None or record["tenant_id"] != tenant_id:
            return {"disposition": "refused", "reason": "cross_tenant_or_unknown"}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "record": {
                "observation_id": record["observation_id"],
                "subject": record["subject"],
                "value": record["value"],
                "version": record["version"],
            },
        }

    def as_of(self, operation: dict[str, Any]) -> dict[str, Any]:
        scope = self._scope(operation.get("claim"))
        if isinstance(scope, str):
            return {"disposition": "refused", "reason": scope}
        tenant_id, _role = scope
        observation_id = str(operation.get("observation_id") or "")
        at = operation.get("at")
        record = self.observations.get(observation_id)
        if record is None or record["tenant_id"] != tenant_id:
            return {"disposition": "refused", "reason": "cross_tenant_or_unknown"}
        if not _is_iso_utc(at):
            return {"disposition": "refused", "reason": "invalid_correction_shape"}
        value = record["original_value"]
        version = record["original_version"]
        for entry in reversed(self.entries):
            if entry["observation_id"] != observation_id:
                continue
            if entry["corrected_at"] <= at:
                value = entry["corrected_value"]
                version = entry["new_version"]
                break
        return {
            "disposition": "accepted",
            "reason": "ok",
            "record": {"observation_id": observation_id, "value": value, "version": version, "at": at},
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "seed_observation":
            return self.seed_observation(operation)
        if op_type == "correct_observation":
            return self.correct_observation(operation)
        if op_type == "rollback_correction":
            return self.rollback_correction(operation)
        if op_type == "view_observation":
            return self.view_observation(operation)
        if op_type == "as_of":
            return self.as_of(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}
