"""Offline contract tests for subject deletion across storage and backups (#1216).

Covers UAD-E16-WP14 (#1200), UAD-E16-WP14-T01 (#1216), UAD-E16-WP14-T01-ST01
(#1241), and UAD-E16-WP14-T01-ST02 (#1242) using Python 3.12+ stdlib + pytest:
  - Doc-sync parity between docs/security/deletion.md and
    tests/fixtures/security/deletion.json.
  - Five-phase state machine separation (request_authentication,
    scope_verification, purge, retry, final_acknowledgement) where rejected
    or mismatched requests never mutate subject data.
  - Fictional tenant mismatch, duplicate idempotency key replay vs conflict,
    and repeated deletion.
  - Purge across user_data, derived_views, and async_copies while preserving
    independent hardware_catalog and software_catalog facts (including shared
    catalog references).
  - Identifier-free verifiable receipts and explicit reporting of blocked
    backup classes and active legal holds.
  - In-flight ingestion fencing and snapshot restore-and-reapply comparing
    visibility before and after reconciliation within time-bound evidence.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent  # docs/security
ROOT = HERE.parents[1]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

MODULE_PATH = HERE / "e16_wp14_specify_subject_deletion_across_storage_and_back.py"
SPEC = importlib.util.spec_from_file_location(
    "e16_wp14_specify_subject_deletion_across_storage_and_back",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

DeletionError = MOD.DeletionError
DeletionErrorCode = MOD.DeletionErrorCode
DeletionPrincipal = MOD.DeletionPrincipal
DeletionRequest = MOD.DeletionRequest
DeletionState = MOD.DeletionState
LegalHold = MOD.LegalHold
SubjectDeletionStore = MOD.SubjectDeletionStore
parse_backup_hold_classes_from_doc = MOD.parse_backup_hold_classes_from_doc
parse_state_machine_from_doc = MOD.parse_state_machine_from_doc
parse_storage_targets_from_doc = MOD.parse_storage_targets_from_doc
verify_receipt_digest = MOD.verify_receipt_digest
verify_receipt_redaction = MOD.verify_receipt_redaction

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "deletion.json"
DOC_PATH = HERE / "deletion.md"
SECURITY_TESTS_FIXTURE = ROOT / "tests" / "fixtures" / "security" / "security-tests.json"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _store(fixture: dict) -> SubjectDeletionStore:
    return SubjectDeletionStore(
        fixture["initial_dataset"],
        evidence_retention_days=fixture["evidence_retention_days"],
        max_purge_retries=fixture["max_purge_retries"],
    )


def _alpha_admin(fixture: dict) -> DeletionPrincipal:
    return DeletionPrincipal(
        actor_id="synth-admin-alpha-01",
        role="tenant_admin",
        tenant_id=fixture["tenants"]["alpha"],
        authenticated=True,
        step_up_verified=True,
    )


def _assert_subject_state_unchanged(before: dict, after: dict) -> None:
    for key in (
        "user_data",
        "derived_views",
        "async_copies",
        "hardware_catalog",
        "software_catalog",
        "tombstones",
        "fences",
    ):
        assert before[key] == after[key], f"unexpected mutation in {key}"


# ------------------------------------------------------------------ doc-sync

def test_fixture_is_synthetic_and_redaction_clean() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False

    sec_tests = json.loads(SECURITY_TESTS_FIXTURE.read_text(encoding="utf-8"))
    forbidden_keys = {
        str(k).lower()
        for k in sec_tests["controls"]["secret_redaction"]["forbidden_key_names"]
    }

    found_keys: set[str] = set()

    def _walk(node: object) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                found_keys.add(str(k).lower())
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(fixture)
    assert not (forbidden_keys & found_keys)


def test_doc_tables_match_fixture_exactly() -> None:
    fixture = _fixture()
    doc_text = _doc()
    assert parse_state_machine_from_doc(doc_text) == fixture["state_machine_phases"]
    assert parse_storage_targets_from_doc(doc_text) == fixture["storage_targets"]
    assert parse_backup_hold_classes_from_doc(doc_text) == fixture["backup_hold_classes"]


# ---------------------------------------------------- happy path & receipts

def test_device_deletion_purges_stores_views_copies_preserves_catalog_and_reports_backups() -> None:
    fixture = _fixture()
    store = _store(fixture)
    initial_hw = copy.deepcopy(store.hardware_catalog)
    initial_sw = copy.deepcopy(store.software_catalog)

    sc = fixture["scenarios"]["happy_path_device_deletion"]
    result = store.execute_deletion(
        _alpha_admin(fixture),
        DeletionRequest(
            tenant_id=sc["tenant_id"],
            scope_kind=sc["scope_kind"],
            target_id=sc["target_id"],
            idempotency_key=sc["idempotency_key"],
            requested_at=sc["requested_at"],
        ),
    )

    assert result.final_state == DeletionState.ACKNOWLEDGED
    assert result.error is None
    assert result.idempotent_replay is False
    assert result.state_history == (
        "RECEIVED",
        "AUTHENTICATED",
        "SCOPE_VERIFIED",
        "PURGING",
        "PURGE_COMPLETE",
        "ACKNOWLEDGED",
    )

    # alpha_dev_1 removed across user_data, derived_views, and async_copies;
    # alpha_dev_2 and beta_dev_1 remain intact.
    alpha_dev_1 = fixture["devices"]["alpha_dev_1"]
    alpha_dev_2 = fixture["devices"]["alpha_dev_2"]
    beta_dev_1 = fixture["devices"]["beta_dev_1"]
    vis = store.visible_inventory_summary()
    for store_name, dev_ids in vis["device_ids_by_store"].items():
        assert alpha_dev_1 not in dev_ids, f"{store_name} still contains deleted device"
    assert alpha_dev_2 in vis["device_ids_by_store"]["user_data.devices"]
    assert beta_dev_1 in vis["device_ids_by_store"]["user_data.devices"]
    assert beta_dev_1 in vis["device_ids_by_store"]["derived_views.device_inventory_view"]
    assert beta_dev_1 in vis["device_ids_by_store"]["async_copies.cache_entries"]

    # Independent catalog facts are never deleted.
    assert store.hardware_catalog == initial_hw
    assert store.software_catalog == initial_sw

    # Verifiable, identifier-free receipt + explicit blocked backup reporting.
    receipt = result.receipt
    assert receipt is not None
    assert receipt["receipt_version"] == fixture["receipt_version"]
    assert receipt["catalog_facts_deleted"] == 0
    assert receipt["catalog_facts_preserved"] == {
        "hardware_catalog": len(initial_hw),
        "software_catalog": len(initial_sw),
    }
    assert receipt["tombstone_count"] > 0
    verify_receipt_digest(receipt)
    verify_receipt_redaction(
        receipt,
        sensitive_identifiers=[
            *store.all_sensitive_identifiers(),
            "synth-admin-alpha-01",
            alpha_dev_1,
            fixture["tenants"]["alpha"],
            fixture["subjects"]["alpha_user_1"],
        ],
    )

    blocked_classes = {b["backup_class"]: b for b in receipt["blocked_backup_classes"]}
    assert "immutable_worm_snapshot" in blocked_classes
    assert (
        blocked_classes["immutable_worm_snapshot"]["status"]
        == "blocked_immutable_requires_restore_reconciliation"
    )
    assert "legal_hold_backup_archive" in blocked_classes
    assert blocked_classes["legal_hold_backup_archive"]["status"] == "blocked_active_legal_hold"
    assert len(receipt["purged_backup_indexes"]) == 1
    assert receipt["purged_backup_indexes"][0]["backup_class"] == "mutable_backup_index"

    # Tampered receipt digest fails closed.
    tampered = copy.deepcopy(receipt)
    tampered["tombstone_count"] = 999
    with pytest.raises(DeletionError) as exc_info:
        verify_receipt_digest(tampered)
    assert exc_info.value.code == DeletionErrorCode.RECEIPT_DIGEST_MISMATCH


def test_shared_catalog_references_survive_full_tenant_deletion() -> None:
    fixture = _fixture()
    store = _store(fixture)
    initial_hw = copy.deepcopy(store.hardware_catalog)
    initial_sw = copy.deepcopy(store.software_catalog)

    for idx, tenant_key in enumerate(("alpha", "beta"), start=1):
        tenant_id = fixture["tenants"][tenant_key]
        principal = DeletionPrincipal(
            actor_id=f"synth-admin-{tenant_key}",
            role="tenant_admin",
            tenant_id=tenant_id,
        )
        res = store.execute_deletion(
            principal,
            DeletionRequest(
                tenant_id=tenant_id,
                scope_kind="tenant",
                target_id=None,
                idempotency_key=f"idem-full-del-{idx}",
                requested_at="2026-06-01T12:00:00Z",
            ),
        )
        assert res.final_state == DeletionState.ACKNOWLEDGED

    # Zero observations/installations remain, yet shared catalog facts remain untouched.
    assert store.user_data["observations"] == []
    assert store.user_data["installations"] == []
    assert store.hardware_catalog == initial_hw
    assert store.software_catalog == initial_sw


# ----------------------------- state machine rejections, mismatch, idempotency

@pytest.mark.parametrize(
    ("principal_kwargs", "expected_code"),
    [
        ({"authenticated": False}, DeletionErrorCode.UNAUTHENTICATED),
        ({"role": "collector_service"}, DeletionErrorCode.UNAUTHORIZED_ROLE),
        ({"role": "catalog_maintainer"}, DeletionErrorCode.UNAUTHORIZED_ROLE),
        ({"role": "platform_operator", "operator_opt_in_signed": False}, DeletionErrorCode.UNAUTHORIZED_ROLE),
        ({"step_up_verified": False}, DeletionErrorCode.STEP_UP_REQUIRED),
        ({"role": "human_user", "subject_id": "synth-subject-alpha-02"}, DeletionErrorCode.UNAUTHORIZED_ROLE),
    ],
)
def test_auth_rejections_fail_closed_with_zero_subject_mutations(
    principal_kwargs: dict,
    expected_code: DeletionErrorCode,
) -> None:
    fixture = _fixture()
    store = _store(fixture)
    before = store.snapshot_state()

    base = {
        "actor_id": "synth-actor-test",
        "role": "tenant_admin",
        "tenant_id": fixture["tenants"]["alpha"],
        "subject_id": fixture["subjects"]["alpha_user_1"],
        "authenticated": True,
        "step_up_verified": True,
        "operator_opt_in_signed": False,
    }
    base.update(principal_kwargs)
    principal = DeletionPrincipal(**base)

    # human_user testing subject scope mismatch vs tenant_admin scope
    scope_kind = "subject" if principal.role == "human_user" else "device"
    target_id = (
        fixture["subjects"]["alpha_user_1"]
        if scope_kind == "subject"
        else fixture["devices"]["alpha_dev_1"]
    )
    res = store.execute_deletion(
        principal,
        DeletionRequest(
            tenant_id=fixture["tenants"]["alpha"],
            scope_kind=scope_kind,
            target_id=target_id,
            idempotency_key="idem-auth-reject-01",
            requested_at="2026-06-01T12:00:00Z",
        ),
    )

    assert res.final_state == DeletionState.REJECTED_AUTH
    assert res.receipt is None
    assert res.error is not None and res.error.code == expected_code
    assert res.state_history == ("RECEIVED", "REJECTED_AUTH")
    _assert_subject_state_unchanged(before, store.snapshot_state())


def test_fictional_tenant_mismatch_never_mutates_state() -> None:
    fixture = _fixture()
    store = _store(fixture)
    before = store.snapshot_state()

    sc = fixture["scenarios"]["fictional_tenant_mismatch"]
    fictional_principal = DeletionPrincipal(
        actor_id="synth-admin-fictional",
        role="tenant_admin",
        tenant_id=sc["principal_tenant_id"],
    )
    res = store.execute_deletion(
        fictional_principal,
        DeletionRequest(
            tenant_id=sc["request_tenant_id"],
            scope_kind=sc["scope_kind"],
            target_id=sc["target_id"],
            idempotency_key=sc["idempotency_key"],
            requested_at=sc["requested_at"],
        ),
    )
    assert res.final_state == DeletionState.REJECTED_SCOPE
    assert res.receipt is None
    assert res.error is not None and res.error.code == DeletionErrorCode.TENANT_MISMATCH
    assert res.state_history == ("RECEIVED", "AUTHENTICATED", "REJECTED_SCOPE")
    _assert_subject_state_unchanged(before, store.snapshot_state())

    # Unknown tenant matching principal tenant also fails closed with zero mutations.
    res_unknown = store.execute_deletion(
        fictional_principal,
        DeletionRequest(
            tenant_id=sc["principal_tenant_id"],
            scope_kind="tenant",
            target_id=None,
            idempotency_key="idem-unknown-tenant-01",
            requested_at=sc["requested_at"],
        ),
    )
    assert res_unknown.final_state == DeletionState.REJECTED_SCOPE
    assert res_unknown.error is not None and res_unknown.error.code == DeletionErrorCode.TENANT_MISMATCH
    _assert_subject_state_unchanged(before, store.snapshot_state())


@pytest.mark.parametrize(
    ("bad_ts", "bad_idem", "expected_code"),
    [
        ("2026-06-01T12:00:00", "idem-ts-1", DeletionErrorCode.INVALID_TIMESTAMP),
        ("2026-06-01T12:00:00+02:00", "idem-ts-2", DeletionErrorCode.INVALID_TIMESTAMP),
        ("2026-06-01T12:00:00Z", "", DeletionErrorCode.MISSING_IDEMPOTENCY_KEY),
    ],
)
def test_invalid_timestamp_or_missing_idempotency_fails_closed(
    bad_ts: str,
    bad_idem: str,
    expected_code: DeletionErrorCode,
) -> None:
    fixture = _fixture()
    store = _store(fixture)
    before = store.snapshot_state()

    res = store.execute_deletion(
        _alpha_admin(fixture),
        DeletionRequest(
            tenant_id=fixture["tenants"]["alpha"],
            scope_kind="device",
            target_id=fixture["devices"]["alpha_dev_1"],
            idempotency_key=bad_idem,
            requested_at=bad_ts,
        ),
    )
    assert res.final_state == DeletionState.REJECTED_SCOPE
    assert res.error is not None and res.error.code == expected_code
    _assert_subject_state_unchanged(before, store.snapshot_state())


def test_duplicate_idempotency_key_replay_conflict_and_repeated_deletion() -> None:
    fixture = _fixture()
    store = _store(fixture)
    sc = fixture["scenarios"]["happy_path_device_deletion"]
    req = DeletionRequest(
        tenant_id=sc["tenant_id"],
        scope_kind=sc["scope_kind"],
        target_id=sc["target_id"],
        idempotency_key=sc["idempotency_key"],
        requested_at=sc["requested_at"],
    )
    first = store.execute_deletion(_alpha_admin(fixture), req)
    assert first.final_state == DeletionState.ACKNOWLEDGED
    after_first = store.snapshot_state()

    # Exact duplicate idempotency key replays receipt with zero extra mutations.
    replay = store.execute_deletion(_alpha_admin(fixture), req)
    assert replay.final_state == DeletionState.IDEMPOTENT_REPLAY
    assert replay.idempotent_replay is True
    assert replay.receipt == first.receipt
    assert replay.state_history == ("RECEIVED", "AUTHENTICATED", "IDEMPOTENT_REPLAY")
    _assert_subject_state_unchanged(after_first, store.snapshot_state())

    # Same idempotency key with a different target fails closed without mutating alpha_dev_2.
    conf_sc = fixture["scenarios"]["duplicate_idempotency_conflict"]
    conflict = store.execute_deletion(
        _alpha_admin(fixture),
        DeletionRequest(
            tenant_id=conf_sc["tenant_id"],
            scope_kind=conf_sc["scope_kind"],
            target_id=conf_sc["target_id"],
            idempotency_key=conf_sc["idempotency_key"],
            requested_at=conf_sc["requested_at"],
        ),
    )
    assert conflict.final_state == DeletionState.REJECTED_SCOPE
    assert conflict.error is not None and conflict.error.code == DeletionErrorCode.IDEMPOTENCY_CONFLICT
    _assert_subject_state_unchanged(after_first, store.snapshot_state())

    # Repeated deletion with a new idempotency key for the already-deleted device succeeds cleanly.
    repeat_new_key = store.execute_deletion(
        _alpha_admin(fixture),
        DeletionRequest(
            tenant_id=sc["tenant_id"],
            scope_kind=sc["scope_kind"],
            target_id=sc["target_id"],
            idempotency_key="idem-synth-delete-alpha-dev1-repeat-02",
            requested_at="2026-06-01T12:20:00Z",
        ),
    )
    assert repeat_new_key.final_state == DeletionState.ACKNOWLEDGED
    assert repeat_new_key.receipt is not None
    assert repeat_new_key.receipt["deleted_counts"] == {}
    assert repeat_new_key.receipt["tombstone_count"] == 0
    assert len(store.tombstones) == len(after_first["tombstones"])


# -------------------------------------------- retry, in-flight, legal holds

def test_transient_async_copy_failure_retries_and_exhaustion_fails_closed() -> None:
    fixture = _fixture()
    sc = fixture["scenarios"]["happy_path_device_deletion"]
    req = DeletionRequest(
        tenant_id=sc["tenant_id"],
        scope_kind=sc["scope_kind"],
        target_id=sc["target_id"],
        idempotency_key=sc["idempotency_key"],
        requested_at=sc["requested_at"],
    )

    # 2 transient failures <= max_purge_retries (3): succeeds via RETRYING.
    store_ok = _store(fixture)
    res_ok = store_ok.execute_deletion(
        _alpha_admin(fixture),
        req,
        transient_failures={"async_copies.export_staging": 2},
    )
    assert res_ok.final_state == DeletionState.ACKNOWLEDGED
    assert "PURGE_PARTIAL" in res_ok.state_history
    assert res_ok.state_history.count("RETRYING") == 2
    assert res_ok.receipt is not None
    assert res_ok.receipt["retry_attempts_used"] == 2
    assert store_ok.async_copies["export_staging"] == []

    # 4 transient failures > max_purge_retries (3): fails closed without receipt.
    store_fail = _store(fixture)
    res_fail = store_fail.execute_deletion(
        _alpha_admin(fixture),
        req,
        transient_failures={"async_copies.export_staging": 4},
    )
    assert res_fail.final_state == DeletionState.FAILED_RETRY_EXHAUSTED
    assert res_fail.receipt is None
    assert res_fail.error is not None and res_fail.error.code == DeletionErrorCode.RETRY_EXHAUSTED


def test_in_flight_ingestion_fenced_for_deleted_device_but_allows_other_devices() -> None:
    fixture = _fixture()
    store = _store(fixture)
    sc = fixture["scenarios"]["happy_path_device_deletion"]
    del_res = store.execute_deletion(
        _alpha_admin(fixture),
        DeletionRequest(
            tenant_id=sc["tenant_id"],
            scope_kind=sc["scope_kind"],
            target_id=sc["target_id"],
            idempotency_key=sc["idempotency_key"],
            requested_at=sc["requested_at"],
        ),
    )
    assert del_res.final_state == DeletionState.ACKNOWLEDGED

    inflight = fixture["scenarios"]["in_flight_ingestion_fenced"]
    with pytest.raises(DeletionError) as exc_info:
        store.ingest_observation(
            {
                "record_id": inflight["record_id"],
                "tenant_id": inflight["tenant_id"],
                "subject_id": inflight["subject_id"],
                "device_id": inflight["device_id"],
                "source_id": inflight["source_id"],
                "source_record_id": inflight["source_record_id"],
                "catalog_id": inflight["catalog_id"],
                "payload_sha256": inflight["payload_sha256"],
                "observed_at": inflight["observed_at"],
            },
            ingested_at="2026-06-01T12:00:05Z",
        )
    assert exc_info.value.code == DeletionErrorCode.SUBJECT_DELETED
    assert all(
        r["device_id"] != inflight["device_id"] for r in store.user_data["raw_envelopes"]
    )

    # Unrelated active device beta_dev_1 continues ingesting normally.
    status = store.ingest_observation(
        {
            "record_id": "raw-beta-2",
            "tenant_id": fixture["tenants"]["beta"],
            "subject_id": fixture["subjects"]["beta_user_1"],
            "device_id": fixture["devices"]["beta_dev_1"],
            "source_id": "33333333-3333-4333-8333-333333333301",
            "source_record_id": "boinc-host-synth-beta-02",
            "catalog_id": fixture["catalog_ids"]["hw_gpu_shared"],
            "payload_sha256": "sha256-synth-raw-beta-2",
            "observed_at": "2026-06-01T12:00:04Z",
        },
        ingested_at="2026-06-01T12:00:06Z",
    )
    assert status == "accepted"


def test_legal_hold_blocks_only_held_scope_and_reports_explicitly_in_receipt() -> None:
    fixture = _fixture()
    store = _store(fixture)
    sc = fixture["scenarios"]["legal_hold_partial_block"]
    store.register_legal_hold(
        LegalHold(
            hold_id=sc["hold_id"],
            tenant_id=sc["tenant_id"],
            scope=sc["hold_scope"],
            target_id=sc["hold_target_id"],
            placed_at=datetime.fromisoformat(sc["placed_at"].replace("Z", "+00:00")),
            released_at=None,
        )
    )

    res = store.execute_deletion(
        _alpha_admin(fixture),
        DeletionRequest(
            tenant_id=sc["tenant_id"],
            scope_kind=sc["delete_scope_kind"],
            target_id=sc["delete_target_id"],
            idempotency_key=sc["idempotency_key"],
            requested_at=sc["requested_at"],
        ),
    )
    assert res.final_state == DeletionState.ACKNOWLEDGED
    receipt = res.receipt
    assert receipt is not None
    assert len(receipt["blocked_legal_holds"]) == 1
    assert receipt["blocked_legal_holds"][0]["scope"] == "device"
    assert receipt["blocked_legal_holds"][0]["reason"] == "active_legal_hold"
    assert receipt["held_counts"]

    # Held alpha_dev_2 stays protected (including compute telemetry), while unheld alpha_dev_1 is purged.
    vis = store.visible_inventory_summary()
    assert fixture["devices"]["alpha_dev_1"] not in vis["device_ids_by_store"]["user_data.devices"]
    assert fixture["devices"]["alpha_dev_2"] in vis["device_ids_by_store"]["user_data.devices"]
    assert fixture["devices"]["alpha_dev_2"] in vis["device_ids_by_store"]["user_data.telemetry"]

    # Receipt still exposes zero raw identifiers (neither hold_id nor device_id).
    verify_receipt_redaction(
        receipt,
        sensitive_identifiers=[
            *store.all_sensitive_identifiers(),
            sc["hold_id"],
            fixture["tenants"]["alpha"],
        ],
    )


# ------------------------------------ restore-and-reapply & visibility delta

def test_restore_snapshot_compares_visibility_before_and_after_reconciliation() -> None:
    fixture = _fixture()
    store = _store(fixture)
    rest_sc = fixture["scenarios"]["restore_reapply"]

    # Snapshot taken BEFORE deletion & hold enforcement.
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    # Place legal hold on alpha_dev_2 and delete alpha_dev_1.
    hold_sc = fixture["scenarios"]["legal_hold_partial_block"]
    store.register_legal_hold(
        LegalHold(
            hold_id=hold_sc["hold_id"],
            tenant_id=hold_sc["tenant_id"],
            scope=hold_sc["hold_scope"],
            target_id=hold_sc["hold_target_id"],
            placed_at=datetime.fromisoformat(hold_sc["placed_at"].replace("Z", "+00:00")),
            released_at=None,
        )
    )
    del_sc = fixture["scenarios"]["happy_path_device_deletion"]
    del_res = store.execute_deletion(
        _alpha_admin(fixture),
        DeletionRequest(
            tenant_id=del_sc["tenant_id"],
            scope_kind=del_sc["scope_kind"],
            target_id=del_sc["target_id"],
            idempotency_key=del_sc["idempotency_key"],
            requested_at=del_sc["requested_at"],
        ),
    )
    assert del_res.final_state == DeletionState.ACKNOWLEDGED

    # Unreconciled restore cannot be promoted.
    with pytest.raises(DeletionError) as unrec_exc:
        store.restore_and_reconcile_snapshot(
            snapshot,
            reconcile_at=rest_sc["reconcile_at"],
            promote=False,
        )
    assert unrec_exc.value.code == DeletionErrorCode.UNRECONCILED_RESTORE

    # Reconciled restore compares visibility before and after tombstone/hold reapplication.
    before_vis, after_vis, rec_receipt = store.restore_and_reconcile_snapshot(
        snapshot,
        reconcile_at=rest_sc["reconcile_at"],
        promote=True,
    )

    alpha_dev_1 = fixture["devices"]["alpha_dev_1"]
    alpha_dev_2 = fixture["devices"]["alpha_dev_2"]
    beta_dev_1 = fixture["devices"]["beta_dev_1"]

    # Before reconciliation, snapshot still contains previously deleted alpha_dev_1.
    assert alpha_dev_1 in before_vis["device_ids_by_store"]["user_data.devices"]
    assert alpha_dev_1 in before_vis["device_ids_by_store"]["derived_views.device_inventory_view"]
    assert alpha_dev_1 in before_vis["device_ids_by_store"]["async_copies.export_staging"]

    # After reconciliation, alpha_dev_1 cannot be re-exposed in any store, view, or copy.
    for store_name, dev_ids in after_vis["device_ids_by_store"].items():
        assert alpha_dev_1 not in dev_ids, f"restored {store_name} re-exposed deleted device"

    # Active beta_dev_1 and held alpha_dev_2 remain visible as expected; catalogs stay intact.
    assert beta_dev_1 in after_vis["device_ids_by_store"]["user_data.devices"]
    assert alpha_dev_2 in after_vis["device_ids_by_store"]["user_data.devices"]
    assert after_vis["catalog_counts"] == before_vis["catalog_counts"]

    # Register an additional hold covering alpha_dev_2 during restore to confirm held_count > 0.
    assert rec_receipt["promotable"] is True
    assert rec_receipt["removed_count"] > 0
    assert rec_receipt["kept_count"] > 0
    verify_receipt_digest(rec_receipt)
    verify_receipt_redaction(
        rec_receipt,
        sensitive_identifiers=[
            *store.all_sensitive_identifiers(),
            rest_sc["backup_id"],
        ],
    )

    # Restore attempted past time-bound evidence / backup retention window fails closed.
    with pytest.raises(DeletionError) as exp_exc:
        store.restore_and_reconcile_snapshot(
            snapshot,
            reconcile_at=rest_sc["expired_evidence_at"],
            promote=True,
        )
    assert exp_exc.value.code == DeletionErrorCode.EVIDENCE_EXPIRED


def test_restore_reconciliation_legal_hold_wins_over_tombstone() -> None:
    fixture = _fixture()
    store = _store(fixture)
    rest_sc = fixture["scenarios"]["restore_reapply"]
    snapshot = store.take_synthetic_backup(rest_sc["backup_id"])

    # Delete both alpha_dev_1 and alpha_dev_2 via tenant-wide deletion.
    del_res = store.execute_deletion(
        _alpha_admin(fixture),
        DeletionRequest(
            tenant_id=fixture["tenants"]["alpha"],
            scope_kind="tenant",
            target_id=None,
            idempotency_key="idem-tenant-before-hold-01",
            requested_at="2026-06-01T12:00:00Z",
        ),
    )
    assert del_res.final_state == DeletionState.ACKNOWLEDGED

    # Place a legal hold on alpha_dev_2 effective before reconciliation.
    hold_sc = fixture["scenarios"]["legal_hold_partial_block"]
    store.register_legal_hold(
        LegalHold(
            hold_id=hold_sc["hold_id"],
            tenant_id=hold_sc["tenant_id"],
            scope=hold_sc["hold_scope"],
            target_id=hold_sc["hold_target_id"],
            placed_at=datetime(2026, 6, 1, 18, 0, 0, tzinfo=timezone.utc),
            released_at=None,
        )
    )

    _, after_vis, rec_receipt = store.restore_and_reconcile_snapshot(
        snapshot,
        reconcile_at=rest_sc["reconcile_at"],
        promote=True,
    )
    assert rec_receipt["removed_count"] > 0
    assert rec_receipt["held_count"] > 0
    assert rec_receipt["kept_count"] > 0
    assert fixture["devices"]["alpha_dev_1"] not in after_vis["device_ids_by_store"]["user_data.devices"]
    assert fixture["devices"]["alpha_dev_2"] in after_vis["device_ids_by_store"]["user_data.devices"]
    assert fixture["devices"]["beta_dev_1"] in after_vis["device_ids_by_store"]["user_data.devices"]
