"""Tests for the data lifecycle architecture contract (UAD-E02-WP18-T01).

Standard library only; compatible with Python 3.12+. The module lives in a
hyphenated directory, so it is imported flat after inserting its directory
into sys.path (repo convention).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
REPO_ROOT = MODULE_DIR.parents[2]
assert (REPO_ROOT / "docs" / "architecture" / "three-collections.md").is_file(), "repo root resolution is off"

if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from data_lifecycle import (  # noqa: E402
    CLASS_OWNERS,
    COLLECTION_OWNERS,
    COLLECTIONS,
    DELETION_REASONS,
    DataLifecycleStore,
    RECONCILED_DELETED,
    RESTORE_DRILL_GATE,
    TRANSITIONS,
    run_fixture,
)

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e02" / "lifecycle.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_replay_expectations() -> None:
    failures = run_fixture(FIXTURE_PATH)
    assert not failures, "\n".join(failures)


def test_state_machine_shape() -> None:
    assert set(TRANSITIONS) == {"ingest", "active", "archived", "tombstoned", "reconciled"}
    assert TRANSITIONS["reconciled"] == ()
    assert "active" in TRANSITIONS["ingest"]
    assert "tombstoned" in TRANSITIONS["active"]
    assert "tombstoned" in TRANSITIONS["archived"]
    assert "reconciled" in TRANSITIONS["tombstoned"]


def test_domain_owners_cover_every_collection_and_class() -> None:
    assert set(COLLECTION_OWNERS) == set(COLLECTIONS)
    assert COLLECTION_OWNERS["user_data"] == "uad_user_data_owner"
    assert COLLECTION_OWNERS["hardware_catalog"] == "uad_hardware_catalog_owner"
    assert COLLECTION_OWNERS["software_catalog"] == "uad_software_catalog_owner"
    assert set(CLASS_OWNERS) == {"raw_data", "projected_history", "audit_logs", "platform_backups"}
    assert CLASS_OWNERS["raw_data"] == "tenant_data_owner"
    assert CLASS_OWNERS["audit_logs"] == "platform_operator"


def test_held_record_survives_deletion_and_drill_requires_it() -> None:
    store = DataLifecycleStore()
    store.ingest_record({"record": {"record_id": "h-1", "collection": "user_data", "tenant_id": "t-1", "payload": "x"}})
    store.activate({"record_id": "h-1"})
    store.place_hold({"record_id": "h-1", "hold_id": "hold-1"})
    refused = store.delete_record({"record_id": "h-1", "reason": "erasure"})
    assert refused["disposition"] == "refused"
    assert refused["reason"] == "legal_hold_precedence"
    drill = store.validate_restore_drill({"restored_dataset_ids": []})
    assert drill["disposition"] == "refused"
    assert drill["reason"] == "legal_hold_violation"
    passing = store.validate_restore_drill({"restored_dataset_ids": ["h-1"]})
    assert passing["disposition"] == "accepted"
    assert passing["gate"] == RESTORE_DRILL_GATE


def test_deletion_emits_scoped_receipt_with_lineage_ids() -> None:
    store = DataLifecycleStore()
    store.ingest_record({"record": {"record_id": "r-1", "collection": "user_data", "tenant_id": "t-1", "payload": "x"}})
    store.activate({"record_id": "r-1"})
    result = store.delete_record({"record_id": "r-1", "reason": "erasure", "deleted_at": "2026-02-01T00:00:00Z"})
    assert result["disposition"] == "accepted"
    assert result["record"]["value_purged"] is True
    tombstone = store.tombstones["r-1"]
    assert tombstone["reason"] == "erasure"
    assert tombstone["payload_digest"].startswith("sha256:")
    receipt = store.receipts[-1]
    assert receipt["status"] == "DELETED"
    assert receipt["tenant_id"] == "t-1"
    reconciled = store.reconcile_deletion({"record_id": "r-1", "restored_dataset_ids": []})
    assert reconciled["disposition"] == "accepted"
    assert reconciled["record"]["state"] == "reconciled"
    assert reconciled["record"]["reconciled_status"] == RECONCILED_DELETED


def test_tenant_scoped_deletion_keeps_unrelated_records() -> None:
    store = DataLifecycleStore()
    for rid, tenant in (("a-1", "tenant-a"), ("a-2", "tenant-a"), ("b-1", "tenant-b")):
        store.ingest_record({"record": {"record_id": rid, "collection": "user_data", "tenant_id": tenant, "payload": rid}})
        store.activate({"record_id": rid})
    store.ingest_record({"record": {"record_id": "hw-1", "collection": "hardware_catalog", "payload": "product"}})
    store.activate({"record_id": "hw-1"})
    result = store.delete_tenant_traces({"tenant_id": "tenant-a"})
    assert result["disposition"] == "accepted"
    receipt = result["receipt"]
    assert receipt["scope"] == "tenant"
    assert receipt["record_ids"] == ["a-1", "a-2"]
    assert store.records["a-1"]["state"] == "tombstoned"
    assert store.records["b-1"]["state"] == "active"
    assert store.records["hw-1"]["state"] == "active"


def test_seal_digest_and_auth_tag_are_deterministic() -> None:
    store = DataLifecycleStore()
    first = store.ingest_record({"record": {"record_id": "s-1", "collection": "user_data", "tenant_id": "t-1", "payload": "payload"}})
    second = DataLifecycleStore().ingest_record({"record": {"record_id": "s-1", "collection": "user_data", "tenant_id": "t-1", "payload": "payload"}})
    assert first["record"]["payload_digest"] == second["record"]["payload_digest"]
    assert first["record"]["auth_tag"] == second["record"]["auth_tag"]
    assert first["record"]["seal_verified"] is True


def test_deletion_reasons_are_closed() -> None:
    assert set(DELETION_REASONS) == {"erasure", "retention_expiry"}
    unknown_op = DataLifecycleStore().apply({"operation": "exfiltrate"})
    assert unknown_op["disposition"] == "refused"
    assert unknown_op["reason"] == "unknown_operation"
