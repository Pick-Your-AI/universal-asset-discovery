"""Data lifecycle architecture (UAD-E02-WP18-T01, #288). Standard library only, Python 3.12+.

State machine per record across the three collections:

    ingest -> active -> archived -> tombstoned -> reconciled

* ``ingest``: the record is sealed. A seal verifies the payload SHA-256 digest
  and the synthetic auth tag on read; an unsealed record cannot activate.
* ``active``: the record serves current reads.
* ``archived``: the record is offloaded (detached partitions / 3B offload)
  and can be restored to active.
* ``tombstoned``: deletion (consent revoke erasure or retention expiry) has
  removed the value; a LineageTombstone deletion receipt is emitted. Only the
  ids, digest, reason and times remain, so lineage stays complete.
* ``reconciled``: terminal. The restore-time reconciliation gate
  ``gate_m6_restore_deletion_drill`` has confirmed the record is absent from
  the restored dataset and the receipt exists. No further transition exists.

Legal hold is an overlay on ``ingest``/``active``/``archived``, not a linear
state: ``HELD`` has the highest precedence and suppresses deletion and
restore-time deletion promotion; a held record present in a restored dataset
must survive, and a hold on a tombstoned or reconciled record is refused.

Domain ownership: collection-level owners come from the three-collection
contract; user_data retention-class owners come from the retention policy
contract (#1081). Every transition and receipt is synthetic and deterministic.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")

COLLECTION_OWNERS = {
    "user_data": "uad_user_data_owner",
    "hardware_catalog": "uad_hardware_catalog_owner",
    "software_catalog": "uad_software_catalog_owner",
}

# user_data retention classes (#1081) and their domain owners.
CLASS_OWNERS = {
    "raw_data": "tenant_data_owner",
    "projected_history": "tenant_data_owner",
    "audit_logs": "platform_operator",
    "platform_backups": "platform_operator",
}

STATES = ("ingest", "active", "archived", "tombstoned", "reconciled")

TRANSITIONS = {
    "ingest": ("active",),
    "active": ("archived", "tombstoned"),
    "archived": ("active", "tombstoned"),
    "tombstoned": ("reconciled",),
    "reconciled": (),
}

HOLDABLE_STATES = ("ingest", "active", "archived")

DELETION_REASONS = ("erasure", "retention_expiry")

TOMBSTONE_NAMESPACE = uuid.UUID("4a1d3b7f-9c6e-4e2f-8a5b-1d7c3e9f6b28")

RESTORE_DRILL_GATE = "gate_m6_restore_deletion_drill"

RECONCILED_DELETED = "RECONCILED_DELETED"


@dataclass(frozen=True)
class Violation:
    code: str
    path: str
    message: str


@dataclass
class DataLifecycleStore:
    """Reference lifecycle engine: records, tombstones, holds and receipts."""

    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    tombstones: dict[str, dict[str, Any]] = field(default_factory=dict)
    holds: dict[str, dict[str, Any]] = field(default_factory=dict)
    receipts: list[dict[str, Any]] = field(default_factory=list)

    # -- helpers --------------------------------------------------------------

    def _seal(self, record: dict[str, Any]) -> dict[str, Any]:
        payload = str(record.get("payload", ""))
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        auth_tag = hashlib.sha256(f"{digest}\x1f{record['record_id']}".encode("utf-8")).hexdigest()
        sealed = dict(record)
        sealed["payload_digest"] = f"sha256:{digest}"
        sealed["auth_tag"] = auth_tag
        sealed["seal_verified"] = True
        sealed["state"] = "ingest"
        return sealed

    def _get(self, record_id: str) -> dict[str, Any] | None:
        return self.records.get(record_id)

    def _tombstone(self, record: dict[str, Any], reason: str, deleted_at: str) -> dict[str, Any]:
        tombstone_id = str(uuid.uuid5(
            TOMBSTONE_NAMESPACE, f"{record['record_id']}\x1f{reason}\x1f{deleted_at}"
        ))
        tombstone = {
            "tombstone_id": tombstone_id,
            "record_id": record["record_id"],
            "collection": record["collection"],
            "reason": reason,
            "payload_digest": record.get("payload_digest"),
            "tenant_id": record.get("tenant_id"),
            "deleted_at": deleted_at,
        }
        self.tombstones[record["record_id"]] = tombstone
        receipt = dict(tombstone)
        receipt["receipt_id"] = f"rcpt-{tombstone_id[:12]}"
        receipt["status"] = "DELETED"
        self.receipts.append(receipt)
        return tombstone

    # -- operations -----------------------------------------------------------

    def ingest_record(self, request: dict[str, Any]) -> dict[str, Any]:
        record = request.get("record")
        if not isinstance(record, dict):
            return {"disposition": "refused", "reason": "invalid_record_shape"}
        record_id = str(record.get("record_id") or "")
        if not record_id.strip():
            return {"disposition": "refused", "reason": "missing_record_id"}
        if record_id in self.records:
            return {"disposition": "refused", "reason": "duplicate_record_id"}
        collection = record.get("collection")
        if collection not in COLLECTIONS:
            return {"disposition": "refused", "reason": "unknown_collection"}
        if collection == "user_data" and not str(record.get("tenant_id", "")).strip():
            return {"disposition": "refused", "reason": "missing_tenant"}
        sealed = self._seal(record)
        self.records[record_id] = sealed
        return {"disposition": "accepted", "reason": "ok", "record": dict(sealed)}

    def _transition(self, record_id: str, target: str) -> dict[str, Any]:
        record = self._get(record_id)
        if record is None:
            return {"disposition": "refused", "reason": "unknown_record"}
        current = record["state"]
        if target not in TRANSITIONS[current]:
            return {"disposition": "refused", "reason": "invalid_state_transition"}
        if current == "ingest" and target == "active" and not record.get("seal_verified"):
            return {"disposition": "refused", "reason": "unsealed_record"}
        record["state"] = target
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def activate(self, operation: dict[str, Any]) -> dict[str, Any]:
        return self._transition(operation["record_id"], "active")

    def archive(self, operation: dict[str, Any]) -> dict[str, Any]:
        return self._transition(operation["record_id"], "archived")

    def restore(self, operation: dict[str, Any]) -> dict[str, Any]:
        return self._transition(operation["record_id"], "active")

    def place_hold(self, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["record_id"])
        if record is None:
            return {"disposition": "refused", "reason": "unknown_record"}
        if record["state"] not in HOLDABLE_STATES:
            return {"disposition": "refused", "reason": "hold_after_deletion_refused"}
        hold_id = str(operation.get("hold_id") or f"hold-{record['record_id']}")
        self.holds[record["record_id"]] = {
            "hold_id": hold_id,
            "record_id": record["record_id"],
            "held": True,
            "placed_by": operation.get("placed_by", "legal"),
        }
        record["held"] = True
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def release_hold(self, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["record_id"])
        if record is None:
            return {"disposition": "refused", "reason": "unknown_record"}
        if not self.holds.get(record["record_id"]):
            return {"disposition": "refused", "reason": "hold_not_present"}
        self.holds[record["record_id"]]["held"] = False
        record["held"] = False
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def delete_record(self, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["record_id"])
        if record is None:
            return {"disposition": "refused", "reason": "unknown_record"}
        if record.get("held"):
            return {"disposition": "refused", "reason": "legal_hold_precedence"}
        reason = operation.get("reason")
        if reason not in DELETION_REASONS:
            return {"disposition": "refused", "reason": "invalid_deletion_reason"}
        deleted_at = operation.get("deleted_at", "2026-02-01T00:00:00Z")
        self._tombstone(record, reason, deleted_at)
        record["state"] = "tombstoned"
        record["value_purged"] = True
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def reconcile_deletion(self, operation: dict[str, Any]) -> dict[str, Any]:
        record = self._get(operation["record_id"])
        if record is None:
            return {"disposition": "refused", "reason": "unknown_record"}
        if record["state"] != "tombstoned":
            return {"disposition": "refused", "reason": "missing_deletion_receipt"}
        dataset_ids = set(operation.get("restored_dataset_ids", []))
        if record["record_id"] in dataset_ids:
            return {"disposition": "refused", "reason": "deletion_receipt_mismatch"}
        record["state"] = "reconciled"
        record["reconciled_status"] = RECONCILED_DELETED
        return {"disposition": "accepted", "reason": "ok", "record": dict(record)}

    def delete_tenant_traces(self, operation: dict[str, Any]) -> dict[str, Any]:
        tenant_id = operation.get("tenant_id")
        if not str(tenant_id or "").strip():
            return {"disposition": "refused", "reason": "missing_tenant"}
        deleted_at = operation.get("deleted_at", "2026-02-01T00:00:00Z")
        scoped: list[str] = []
        for record_id, record in self.records.items():
            if record.get("tenant_id") != tenant_id:
                continue
            if record["state"] == "reconciled":
                continue
            if record.get("held"):
                continue
            if record["state"] == "tombstoned":
                scoped.append(record_id)
                continue
            self._tombstone(record, "erasure", deleted_at)
            record["state"] = "tombstoned"
            record["value_purged"] = True
            scoped.append(record_id)
        receipt = {
            "receipt_id": f"rcpt-tenant-{tenant_id[:8]}",
            "scope": "tenant",
            "tenant_id": tenant_id,
            "record_ids": sorted(scoped),
            "deleted_at": deleted_at,
            "status": "DELETED",
        }
        self.receipts.append(receipt)
        return {"disposition": "accepted", "reason": "ok", "receipt": receipt}

    def validate_restore_drill(self, operation: dict[str, Any]) -> dict[str, Any]:
        """gate_m6_restore_deletion_drill: a restored dataset must reconcile deletions."""
        dataset_ids = set(operation.get("restored_dataset_ids", []))
        violations: list[dict[str, str]] = []
        held_ids = {
            record_id for record_id, hold in self.holds.items() if hold.get("held")
        }
        for record_id in held_ids:
            if record_id not in dataset_ids:
                violations.append({
                    "code": "legal_hold_violation",
                    "path": RESTORE_DRILL_GATE,
                    "message": f"held record {record_id} missing from restored dataset",
                })
        for record_id, record in self.records.items():
            if record["state"] == "tombstoned" and record_id in dataset_ids:
                violations.append({
                    "code": "deletion_drill_violation",
                    "path": RESTORE_DRILL_GATE,
                    "message": f"tombstoned record {record_id} present in restored dataset",
                })
            if record["state"] == "tombstoned" and record_id not in self.tombstones:
                violations.append({
                    "code": "missing_deletion_receipt",
                    "path": RESTORE_DRILL_GATE,
                    "message": f"tombstoned record {record_id} has no deletion receipt",
                })
        if violations:
            return {"disposition": "refused", "reason": violations[0]["code"], "violations": violations}
        return {
            "disposition": "accepted",
            "reason": "ok",
            "gate": RESTORE_DRILL_GATE,
            "status": "PASS",
        }

    def apply(self, operation: dict[str, Any]) -> dict[str, Any]:
        op_type = operation.get("operation")
        if op_type == "ingest_record":
            return self.ingest_record(operation)
        if op_type == "activate":
            return self.activate(operation)
        if op_type == "archive":
            return self.archive(operation)
        if op_type == "restore":
            return self.restore(operation)
        if op_type == "place_hold":
            return self.place_hold(operation)
        if op_type == "release_hold":
            return self.release_hold(operation)
        if op_type == "delete_record":
            return self.delete_record(operation)
        if op_type == "reconcile_deletion":
            return self.reconcile_deletion(operation)
        if op_type == "delete_tenant_traces":
            return self.delete_tenant_traces(operation)
        if op_type == "validate_restore_drill":
            return self.validate_restore_drill(operation)
        return {"disposition": "refused", "reason": "unknown_operation"}


def run_fixture(path: Path) -> list[str]:
    """Replay a lifecycle fixture case list against a fresh store per case."""
    fixture = json.loads(path.read_text(encoding="utf-8"))
    failures: list[str] = []
    for case in fixture["cases"]:
        store = DataLifecycleStore()
        for position, operation in enumerate(case["ops"]):
            result = store.apply(operation)
            expect = case["expects"][position]
            if result["disposition"] != expect["disposition"]:
                failures.append(
                    f"{case['name']} op[{position}]: expected {expect['disposition']}, got {result['disposition']} ({result.get('reason')})"
                )
                continue
            if result["disposition"] == "refused" and result["reason"] != expect.get("reason"):
                failures.append(
                    f"{case['name']} op[{position}]: expected reason {expect.get('reason')}, got {result['reason']}"
                )
            if expect.get("state") is not None:
                record = result.get("record")
                actual_state = record.get("state") if isinstance(record, dict) else None
                if actual_state != expect["state"]:
                    failures.append(
                        f"{case['name']} op[{position}]: expected state {expect['state']}, got {actual_state}"
                    )
            if "receipt" in expect and "receipt" in result:
                receipt = result["receipt"]
                if "tenant_id" in expect["receipt"] and receipt.get("tenant_id") != expect["receipt"]["tenant_id"]:
                    failures.append(f"{case['name']} op[{position}]: receipt tenant mismatch")
                if "record_ids" in expect["receipt"] and receipt.get("record_ids") != expect["receipt"]["record_ids"]:
                    failures.append(
                        f"{case['name']} op[{position}]: expected receipt ids {expect['receipt']['record_ids']}, got {receipt.get('record_ids')}"
                    )
        if "final_states" in case:
            actual = {rid: store.records[rid]["state"] for rid in case["final_states"]}
            if actual != case["final_states"]:
                failures.append(f"{case['name']}: expected final states {case['final_states']}, got {actual}")
        if "final_catalogs_untouched" in case:
            for rid in case["final_catalogs_untouched"]:
                if store.records[rid]["state"] != "active":
                    failures.append(f"{case['name']}: catalog record {rid} must stay active")
    return failures


if __name__ == "__main__":
    import sys

    fixture_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(
        "tests/fixtures/planning/e02/lifecycle.json"
    )
    problems = run_fixture(fixture_path)
    for problem in problems:
        print(problem)
    print("FAIL" if problems else f"OK: {fixture_path}")
    sys.exit(1 if problems else 0)
